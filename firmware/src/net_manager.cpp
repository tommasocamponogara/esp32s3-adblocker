#include "net_manager.h"

#include <algorithm>
#include <cstring>
#include <unordered_map>

#include "dhcpserver/dhcpserver.h"
#include "dhcpserver/dhcpserver_options.h"
#include "esp_eap_client.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "lwip/ip4_addr.h"
#include "lwip/lwip_napt.h"
#include "mdns.h"
#include "tinyusb.h"
#include "tinyusb_net.h"

static const char* TAG = "net_manager";
static esp_netif_t* s_usb_netif_handle = nullptr;
static const char AP_CAPPORT_URI[] = "http://192.168.4.1/capport";
static const char USB_CAPPORT_URI[] = "http://192.168.5.1/capport";

static void wifi_event_bridge(void* arg, esp_event_base_t base, int32_t id, void* data) {
    auto* mgr = static_cast<NetManager*>(arg);
    if (base == WIFI_EVENT) {
        mgr->handle_wifi_event(id, data);
    } else if (base == IP_EVENT) {
        mgr->handle_ip_event(id, data);
    }
}

static esp_err_t usb_rx_callback(void* buffer, uint16_t len, void* ctx) {
    (void)ctx;
    if (s_usb_netif_handle && buffer && len > 0) {
        esp_netif_receive(s_usb_netif_handle, buffer, len, nullptr);
    }
    return ESP_OK;
}

static void usb_free_rx_buf(void* buf, void* ctx) {
    (void)buf;
    (void)ctx;
}

static esp_err_t usb_netif_transmit(void* h, void* buffer, size_t len) {
    (void)h;
    if (!tud_ready() || !buffer || len == 0 || len > 1600) {
        return ESP_OK;
    }
    return tinyusb_net_send_sync(buffer, static_cast<uint16_t>(len), nullptr, pdMS_TO_TICKS(50));
}

static esp_err_t usb_netif_transmit_wrap(void* h, void* buffer, size_t len, void* netstack_buf) {
    (void)netstack_buf;
    return usb_netif_transmit(h, buffer, len);
}

bool NetManager::init(ConfigStore& cfg_store, OnlineCallback on_online) {
    cfg_store_ = &cfg_store;
    cfg_ = cfg_store.get_config();
    on_online_ = std::move(on_online);
    status_mutex_ = xSemaphoreCreateMutex();
    scan_mutex_ = xSemaphoreCreateMutex();

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    if (!init_wifi(cfg_)) {
        ESP_LOGE(TAG, "Wi-Fi initialization failed");
        return false;
    }

    if (cfg_.enable_usb_ncm) {
        if (!init_usb_ncm()) {
            ESP_LOGW(TAG, "USB-NCM init failed; continuing with Wi-Fi only");
        }
    }

    init_mdns();

    // Background Multi-Wi-Fi auto-connect task (finds strongest known network automatically)
    xTaskCreatePinnedToCore(&NetManager::autoconnect_task_entry, "wifi_auto", 4096,
                            this, tskIDLE_PRIORITY + 2, &autoconnect_task_, 0);
    return true;
}

void NetManager::configure_dhcp_dns(void* netif_ptr, uint32_t ip_addr_nbo, const char* captive_uri) {
    auto* netif = static_cast<esp_netif_t*>(netif_ptr);
    if (!netif) return;

    esp_netif_dns_info_t dns_info{};
    dns_info.ip.type = ESP_IPADDR_TYPE_V4;
    dns_info.ip.u_addr.ip4.addr = ip_addr_nbo;
    esp_netif_dhcps_stop(netif);
    esp_netif_set_dns_info(netif, ESP_NETIF_DNS_MAIN, &dns_info);

    uint8_t dhcps_offer_option = OFFER_DNS;
    esp_netif_dhcps_option(netif, ESP_NETIF_OP_SET, ESP_NETIF_DOMAIN_NAME_SERVER,
                           &dhcps_offer_option, sizeof(dhcps_offer_option));

    // RFC 8910 / DHCP Option 114: set when offline (captive portal), clear when online
    if (captive_uri && captive_uri[0] != '\0') {
        esp_netif_dhcps_option(netif, ESP_NETIF_OP_SET, ESP_NETIF_CAPTIVEPORTAL_URI,
                               const_cast<char*>(captive_uri), std::strlen(captive_uri));
    } else {
        esp_netif_dhcps_option(netif, ESP_NETIF_OP_SET, ESP_NETIF_CAPTIVEPORTAL_URI, nullptr, 0);
    }

    esp_netif_dhcps_start(netif);
}

bool NetManager::init_wifi(const DeviceConfig& cfg) {
    sta_netif_ = esp_netif_create_default_wifi_sta();
    if (cfg.enable_wifi_ap) {
        ap_netif_ = esp_netif_create_default_wifi_ap();
    }

    wifi_init_config_t init_cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init_cfg));

    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_bridge, this, nullptr));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_bridge, this, nullptr));

    wifi_mode_t mode = cfg.enable_wifi_ap ? WIFI_MODE_APSTA : WIFI_MODE_STA;
    ESP_ERROR_CHECK(esp_wifi_set_mode(mode));

    if (cfg.enable_wifi_ap) {
        wifi_config_t ap_cfg{};
        std::strncpy(reinterpret_cast<char*>(ap_cfg.ap.ssid), cfg.ap_ssid.c_str(), sizeof(ap_cfg.ap.ssid) - 1);
        ap_cfg.ap.ssid_len = static_cast<uint8_t>(cfg.ap_ssid.size());
        std::strncpy(reinterpret_cast<char*>(ap_cfg.ap.password), cfg.ap_pass.c_str(), sizeof(ap_cfg.ap.password) - 1);
        ap_cfg.ap.max_connection = 8;
        ap_cfg.ap.authmode = cfg.ap_pass.size() >= 8 ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
        ap_cfg.ap.channel = 6;
        // PMF capable (optional) ensures 100% compatibility with modern Android/iOS/Windows 11
        ap_cfg.ap.pmf_cfg.capable = true;
        ap_cfg.ap.pmf_cfg.required = false;
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_cfg));

        auto* ap = static_cast<esp_netif_t*>(ap_netif_);
        esp_netif_ip_info_t ip_info{};
        IP4_ADDR(&ip_info.ip, 192, 168, 4, 1);
        IP4_ADDR(&ip_info.gw, 192, 168, 4, 1);
        IP4_ADDR(&ip_info.netmask, 255, 255, 255, 0);
        esp_netif_dhcps_stop(ap);
        esp_netif_set_ip_info(ap, &ip_info);
        status_.ap_active = true;
    }

    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));

    // Configure DHCP DNS + Option 114 AFTER esp_wifi_start() so WIFI_EVENT_AP_START cannot overwrite it
    if (cfg.enable_wifi_ap && ap_netif_) {
        esp_netif_ip_info_t ip_info{};
        if (esp_netif_get_ip_info(static_cast<esp_netif_t*>(ap_netif_), &ip_info) == ESP_OK) {
            configure_dhcp_dns(ap_netif_, ip_info.ip.addr, AP_CAPPORT_URI);
            ESP_LOGI(TAG, "AP DHCP configured AFTER start: DNS=192.168.4.1, Option114=%s", AP_CAPPORT_URI);
        }
    }

    // Use HT20 on SoftAP for 100% universal phone/PC/TV association reliability
    if (cfg.enable_wifi_ap) {
        esp_wifi_set_bandwidth(WIFI_IF_AP, WIFI_BW_HT20);
    }
    // Keep HT40 on STA when supported by upstream router
    if (esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT40) != ESP_OK) {
        esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT20);
    }
    return true;
}

bool NetManager::init_usb_ncm() {
    tinyusb_config_t tusb_cfg = {};
    tusb_cfg.external_phy = false;
    if (tinyusb_driver_install(&tusb_cfg) != ESP_OK) {
        ESP_LOGE(TAG, "tinyusb_driver_install failed");
        return false;
    }

    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP);
    mac[0] |= 0x02;
    mac[5] ^= 0x55;

    tinyusb_net_config_t net_cfg = {};
    std::memcpy(net_cfg.mac_addr, mac, 6);
    net_cfg.on_recv_callback = usb_rx_callback;
    net_cfg.free_tx_buffer = nullptr;
    net_cfg.user_context = this;

    if (tinyusb_net_init(TINYUSB_USBDEV_0, &net_cfg) != ESP_OK) {
        ESP_LOGE(TAG, "tinyusb_net_init failed");
        return false;
    }

    esp_netif_inherent_config_t base_cfg = ESP_NETIF_INHERENT_DEFAULT_WIFI_AP();
    base_cfg.if_key = "USB_NCM";
    base_cfg.if_desc = "usb_ncm";
    base_cfg.route_prio = 10;

    esp_netif_ip_info_t ip_info{};
    IP4_ADDR(&ip_info.ip, 192, 168, 5, 1);
    IP4_ADDR(&ip_info.gw, 192, 168, 5, 1);
    IP4_ADDR(&ip_info.netmask, 255, 255, 255, 0);
    base_cfg.ip_info = &ip_info;

    esp_netif_driver_ifconfig_t driver_cfg = {};
    driver_cfg.handle = reinterpret_cast<void*>(1);
    driver_cfg.transmit = usb_netif_transmit;
    driver_cfg.transmit_wrap = usb_netif_transmit_wrap;
    driver_cfg.driver_free_rx_buffer = usb_free_rx_buf;

    esp_netif_config_t netif_cfg = {};
    netif_cfg.base = &base_cfg;
    netif_cfg.driver = &driver_cfg;
    netif_cfg.stack = ESP_NETIF_NETSTACK_DEFAULT_WIFI_AP;

    esp_netif_t* usb_netif = esp_netif_new(&netif_cfg);
    if (!usb_netif) {
        ESP_LOGE(TAG, "esp_netif_new for USB_NCM failed");
        return false;
    }

    esp_netif_set_mac(usb_netif, mac);
    esp_netif_action_start(usb_netif, nullptr, 0, nullptr);
    esp_netif_action_connected(usb_netif, nullptr, 0, nullptr);
    configure_dhcp_dns(usb_netif, ip_info.ip.addr, USB_CAPPORT_URI);

    usb_netif_ = usb_netif;
    s_usb_netif_handle = usb_netif;
    status_.usb_ncm_active = true;
    ESP_LOGI(TAG, "USB-C CDC-NCM active on 192.168.5.1/24 (DHCP Gateway + DNS = 192.168.5.1)");
    return true;
}

std::vector<ScannedNetwork> NetManager::scan_networks(bool force_refresh) {
    std::vector<ScannedNetwork> list;
    if (!scan_mutex_) return list;
    xSemaphoreTake(scan_mutex_, portMAX_DELAY);

    if (!force_refresh && !cached_scan_.empty()) {
        list = cached_scan_;
        xSemaphoreGive(scan_mutex_);
        return list;
    }

    wifi_scan_config_t scan_cfg = {};
    scan_cfg.show_hidden = false;
    scan_cfg.scan_type = WIFI_SCAN_TYPE_ACTIVE;
    scan_cfg.scan_time.active.min = 40;
    scan_cfg.scan_time.active.max = 90;

    if (esp_wifi_scan_start(&scan_cfg, true) == ESP_OK) {
        uint16_t count = 0;
        esp_wifi_scan_get_ap_num(&count);
        if (count > 24) count = 24;
        if (count > 0) {
            std::vector<wifi_ap_record_t> records(count);
            if (esp_wifi_scan_get_ap_records(&count, records.data()) == ESP_OK) {
                std::unordered_map<std::string, ScannedNetwork> dedup;
                for (uint16_t i = 0; i < count; ++i) {
                    std::string ssid(reinterpret_cast<const char*>(records[i].ssid));
                    if (ssid.empty() || ssid == cfg_.ap_ssid) continue;
                    bool is_open = (records[i].authmode == WIFI_AUTH_OPEN);
                    bool is_ent = (records[i].authmode == WIFI_AUTH_WPA2_ENTERPRISE ||
                                   records[i].authmode == WIFI_AUTH_WPA3_ENTERPRISE ||
                                   records[i].authmode == WIFI_AUTH_WPA2_WPA3_ENTERPRISE);
                    auto it = dedup.find(ssid);
                    if (it == dedup.end() || records[i].rssi > it->second.rssi) {
                        dedup[ssid] = {ssid, records[i].rssi, is_open, is_ent};
                    }
                }
                for (auto& kv : dedup) list.push_back(std::move(kv.second));
                std::sort(list.begin(), list.end(),
                          [](const ScannedNetwork& a, const ScannedNetwork& b) { return a.rssi > b.rssi; });
                cached_scan_ = list;
            }
        }
    } else if (!cached_scan_.empty()) {
        list = cached_scan_;
    }

    xSemaphoreGive(scan_mutex_);
    return list;
}

bool NetManager::connect_to_network(const SavedWifiNetwork& net) {
    if (net.ssid.empty()) return false;
    connecting_.store(true, std::memory_order_release);
    online_.store(false, std::memory_order_release);

    esp_wifi_disconnect();
    esp_wifi_sta_enterprise_disable();

    wifi_config_t sta_cfg{};
    std::strncpy(reinterpret_cast<char*>(sta_cfg.sta.ssid), net.ssid.c_str(), sizeof(sta_cfg.sta.ssid) - 1);

    if (!net.eap_user.empty()) {
        // WPA2-Enterprise (e.g., university eduroam via PEAP / TTLS)
        ESP_LOGI(TAG, "Connecting to Enterprise/eduroam SSID '%s' as '%s'",
                 net.ssid.c_str(), net.eap_user.c_str());
        ESP_ERROR_CHECK_WITHOUT_ABORT(esp_wifi_set_config(WIFI_IF_STA, &sta_cfg));
        esp_eap_client_set_identity(reinterpret_cast<const uint8_t*>(net.eap_user.c_str()), net.eap_user.size());
        esp_eap_client_set_username(reinterpret_cast<const uint8_t*>(net.eap_user.c_str()), net.eap_user.size());
        esp_eap_client_set_password(reinterpret_cast<const uint8_t*>(net.pass.c_str()), net.pass.size());
        esp_eap_client_set_ttls_phase2_method(ESP_EAP_TTLS_PHASE2_PAP);
        esp_wifi_sta_enterprise_enable();
    } else {
        // Standard WPA2/WPA3-PSK or Open Wi-Fi (including hotel/university captive portals)
        ESP_LOGI(TAG, "Connecting to Wi-Fi SSID '%s'", net.ssid.c_str());
        std::strncpy(reinterpret_cast<char*>(sta_cfg.sta.password), net.pass.c_str(), sizeof(sta_cfg.sta.password) - 1);
        sta_cfg.sta.threshold.authmode = net.pass.empty() ? WIFI_AUTH_OPEN : WIFI_AUTH_WPA2_PSK;
        ESP_ERROR_CHECK_WITHOUT_ABORT(esp_wifi_set_config(WIFI_IF_STA, &sta_cfg));
    }

    if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
    status_.sta_ssid = net.ssid;
    if (status_mutex_) xSemaphoreGive(status_mutex_);

    esp_err_t err = esp_wifi_connect();
    if (err != ESP_OK) {
        connecting_.store(false, std::memory_order_release);
        return false;
    }
    return true;
}

bool NetManager::try_connect_best_known_network() {
    if (!cfg_store_) return false;
    auto saved = cfg_store_->get_saved_networks();
    if (saved.empty()) return false;

    // Fast path: if only 1 network is saved, connect directly without scanning first
    if (saved.size() == 1) {
        return connect_to_network(saved[0]);
    }

    // Multi-Wi-Fi: scan nearby networks and pick the strongest known match
    auto scanned = scan_networks(true);
    for (const auto& ap : scanned) {
        for (const auto& net : saved) {
            if (ap.ssid == net.ssid) {
                ESP_LOGI(TAG, "Auto-Connect matched saved network '%s' (RSSI=%d dBm)",
                         net.ssid.c_str(), ap.rssi);
                return connect_to_network(net);
            }
        }
    }
    return false;
}

void NetManager::autoconnect_task_entry(void* arg) {
    static_cast<NetManager*>(arg)->autoconnect_loop();
}

void NetManager::autoconnect_loop() {
    // Pre-populate Wi-Fi scan cache right after boot so Captive Portal loads instantly
    vTaskDelay(pdMS_TO_TICKS(800));
    scan_networks(true);

    while (true) {
        if (!online_.load(std::memory_order_acquire) && !connecting_.load(std::memory_order_acquire)) {
            if (try_connect_best_known_network()) {
                vTaskDelay(pdMS_TO_TICKS(12000));
                continue;
            }
        }
        vTaskDelay(pdMS_TO_TICKS(10000));
    }
}

void NetManager::enable_napt_on_interfaces() {
#if IP_NAPT
    if (ap_netif_) {
        esp_netif_ip_info_t info{};
        if (esp_netif_get_ip_info(static_cast<esp_netif_t*>(ap_netif_), &info) == ESP_OK) {
            ip_napt_enable(info.ip.addr, 1);
            ESP_LOGI(TAG, "IPv4 NAPT enabled on Wi-Fi AP (192.168.4.1)");
        }
    }
    if (usb_netif_) {
        esp_netif_ip_info_t info{};
        if (esp_netif_get_ip_info(static_cast<esp_netif_t*>(usb_netif_), &info) == ESP_OK) {
            ip_napt_enable(info.ip.addr, 1);
            ESP_LOGI(TAG, "IPv4 NAPT enabled on USB-NCM (192.168.5.1)");
        }
    }
#else
    ESP_LOGW(TAG, "IP_NAPT is not compiled in lwIP!");
#endif
}

void NetManager::init_mdns() {
    if (mdns_init() == ESP_OK) {
        mdns_hostname_set("noads");
        mdns_instance_name_set("ESP32-S3 Universal AdBlocker");
        mdns_service_add(nullptr, "_http", "_tcp", 80, nullptr, 0);
        ESP_LOGI(TAG, "mDNS started: http://noads.local");
    }
}

void NetManager::handle_wifi_event(int32_t event_id, void* event_data) {
    (void)event_data;
    if (event_id == WIFI_EVENT_STA_DISCONNECTED) {
        online_.store(false, std::memory_order_release);
        connecting_.store(false, std::memory_order_release);
        if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
        status_.sta_connected = false;
        status_.sta_ip.clear();
        if (status_mutex_) xSemaphoreGive(status_mutex_);
        ESP_LOGW(TAG, "STA disconnected (auto-connect task will retry best known Wi-Fi)");
    } else if (event_id == WIFI_EVENT_AP_STACONNECTED) {
        ESP_LOGI(TAG, "Client joined Wi-Fi AP 'Casa_NoAds'");
    }
}

void NetManager::handle_ip_event(int32_t event_id, void* event_data) {
    if (event_id == IP_EVENT_STA_GOT_IP) {
        auto* evt = static_cast<ip_event_got_ip_t*>(event_data);
        char ip_buf[16] = {0};
        esp_ip4addr_ntoa(&evt->ip_info.ip, ip_buf, sizeof(ip_buf));

        online_.store(true, std::memory_order_release);
        connecting_.store(false, std::memory_order_release);
        if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
        status_.sta_connected = true;
        status_.sta_ip = ip_buf;
        if (status_mutex_) xSemaphoreGive(status_mutex_);

        ESP_LOGI(TAG, "STA connected! IP=%s", ip_buf);
        enable_napt_on_interfaces();

        // Clear DHCP Captive Portal Option 114 now that internet access is active
        if (ap_netif_) {
            esp_netif_ip_info_t info{};
            if (esp_netif_get_ip_info(static_cast<esp_netif_t*>(ap_netif_), &info) == ESP_OK) {
                configure_dhcp_dns(ap_netif_, info.ip.addr, nullptr);
            }
        }
        if (usb_netif_) {
            esp_netif_ip_info_t info{};
            if (esp_netif_get_ip_info(static_cast<esp_netif_t*>(usb_netif_), &info) == ESP_OK) {
                configure_dhcp_dns(usb_netif_, info.ip.addr, nullptr);
            }
        }

        if (on_online_) {
            on_online_();
        }
    }
}

NetworkStatus NetManager::get_status() const {
    NetworkStatus copy;
    if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
    copy = status_;
    if (status_mutex_) xSemaphoreGive(status_mutex_);
    return copy;
}

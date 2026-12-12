#include "net_manager.h"

#include <cstring>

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
static NetManager* s_instance = nullptr;
static esp_netif_t* s_usb_netif_handle = nullptr;

static void wifi_event_bridge(void* arg, esp_event_base_t base, int32_t id, void* data) {
    auto* mgr = static_cast<NetManager*>(arg);
    if (base == WIFI_EVENT) {
        mgr->handle_wifi_event(id, data);
    } else if (base == IP_EVENT) {
        mgr->handle_ip_event(id, data);
    }
}

// TinyUSB CDC-NCM RX callback -> feed Ethernet frame into lwIP esp_netif
static esp_err_t usb_rx_callback(void* buffer, uint16_t len, void* ctx) {
    if (s_usb_netif_handle && buffer && len > 0) {
        esp_netif_receive(s_usb_netif_handle, buffer, len, nullptr);
    }
    return ESP_OK;
}

static void usb_free_rx_buf(void* buf, void* ctx) {
    // TinyUSB manages its own RX buffers; nothing to free here
    (void)buf;
    (void)ctx;
}

static esp_err_t usb_netif_transmit(void* h, void* buffer, size_t len) {
    (void)h;
    if (!tud_ready()) {
        return ESP_FAIL;
    }
    return tinyusb_net_send_sync(buffer, len, nullptr, pdMS_TO_TICKS(50));
}

bool NetManager::init(const DeviceConfig& cfg, OnlineCallback on_online) {
    cfg_ = cfg;
    on_online_ = std::move(on_online);
    s_instance = this;

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    if (!init_wifi(cfg)) {
        ESP_LOGE(TAG, "Wi-Fi initialization failed");
        return false;
    }

    if (cfg.enable_usb_ncm) {
        if (!init_usb_ncm()) {
            ESP_LOGW(TAG, "USB-NCM init failed; continuing with Wi-Fi only");
        }
    }

    init_mdns();
    return true;
}

void NetManager::configure_dhcp_dns(void* netif_ptr, uint32_t ip_addr_nbo) {
    auto* netif = static_cast<esp_netif_t*>(netif_ptr);
    if (!netif) return;

    // Offer this interface's own IP as the primary DNS server in DHCP replies
    esp_netif_dns_info_t dns_info{};
    dns_info.ip.type = ESP_IPADDR_TYPE_V4;
    dns_info.ip.u_addr.ip4.addr = ip_addr_nbo;
    esp_netif_dhcps_stop(netif);
    esp_netif_set_dns_info(netif, ESP_NETIF_DNS_MAIN, &dns_info);

    uint8_t dhcps_offer_option = OFFER_DNS;
    esp_netif_dhcps_option(netif, ESP_NETIF_OP_SET, ESP_NETIF_DOMAIN_NAME_SERVER,
                           &dhcps_offer_option, sizeof(dhcps_offer_option));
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
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_cfg));

        // Configure AP subnet 192.168.4.1/24 + DHCP DNS = 192.168.4.1
        auto* ap = static_cast<esp_netif_t*>(ap_netif_);
        esp_netif_ip_info_t ip_info{};
        IP4_ADDR(&ip_info.ip, 192, 168, 4, 1);
        IP4_ADDR(&ip_info.gw, 192, 168, 4, 1);
        IP4_ADDR(&ip_info.netmask, 255, 255, 255, 0);
        esp_netif_dhcps_stop(ap);
        esp_netif_set_ip_info(ap, &ip_info);
        configure_dhcp_dns(ap, ip_info.ip.addr);
        status_.ap_active = true;
    }

    if (!cfg.sta_ssid.empty()) {
        wifi_config_t sta_cfg{};
        std::strncpy(reinterpret_cast<char*>(sta_cfg.sta.ssid), cfg.sta_ssid.c_str(), sizeof(sta_cfg.sta.ssid) - 1);
        std::strncpy(reinterpret_cast<char*>(sta_cfg.sta.password), cfg.sta_pass.c_str(), sizeof(sta_cfg.sta.password) - 1);
        sta_cfg.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_cfg));
    }

    ESP_ERROR_CHECK(esp_wifi_start());

    // Disable Wi-Fi power saving for minimum DNS/NAT latency
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));

    // Attempt HT40 bandwidth with safe fallback to HT20
    if (cfg.enable_wifi_ap) {
        if (esp_wifi_set_bandwidth(WIFI_IF_AP, WIFI_BW_HT40) != ESP_OK) {
            ESP_LOGW(TAG, "HT40 not accepted on AP, falling back to HT20");
            esp_wifi_set_bandwidth(WIFI_IF_AP, WIFI_BW_HT20);
        }
    }
    if (esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT40) != ESP_OK) {
        esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT20);
    }

    if (!cfg.sta_ssid.empty()) {
        esp_wifi_connect();
    } else {
        ESP_LOGW(TAG, "Wi-Fi STA SSID not configured yet. Connect to AP '%s' or USB-NCM to configure.",
                 cfg.ap_ssid.c_str());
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
    mac[0] |= 0x02;  // locally administered MAC for USB-NCM interface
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

    // Create esp_netif with DHCP server on 192.168.5.1/24
    esp_netif_inherent_config_t base_cfg = ESP_NETIF_INHERENT_DEFAULT_WIFI_AP();
    base_cfg.if_key = "USB_NCM";
    base_cfg.if_desc = "usb_ncm";
    base_cfg.route_prio = 50;

    esp_netif_ip_info_t ip_info{};
    IP4_ADDR(&ip_info.ip, 192, 168, 5, 1);
    IP4_ADDR(&ip_info.gw, 192, 168, 5, 1);
    IP4_ADDR(&ip_info.netmask, 255, 255, 255, 0);
    base_cfg.ip_info = &ip_info;

    esp_netif_driver_ifconfig_t driver_cfg = {};
    driver_cfg.handle = reinterpret_cast<void*>(1);
    driver_cfg.transmit = usb_netif_transmit;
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
    configure_dhcp_dns(usb_netif, ip_info.ip.addr);

    usb_netif_ = usb_netif;
    s_usb_netif_handle = usb_netif;
    status_.usb_ncm_active = true;
    ESP_LOGI(TAG, "USB-C CDC-NCM active on 192.168.5.1/24 (DHCP Gateway + DNS = 192.168.5.1)");
    return true;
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
        status_.sta_connected = false;
        status_.sta_ip.clear();
        if (!cfg_.sta_ssid.empty()) {
            ESP_LOGW(TAG, "STA disconnected, reconnecting...");
            esp_wifi_connect();
        }
    }
}

void NetManager::handle_ip_event(int32_t event_id, void* event_data) {
    if (event_id == IP_EVENT_STA_GOT_IP) {
        auto* evt = static_cast<ip_event_got_ip_t*>(event_data);
        char ip_buf[16] = {0};
        esp_ip4addr_ntoa(&evt->ip_info.ip, ip_buf, sizeof(ip_buf));
        status_.sta_connected = true;
        status_.sta_ip = ip_buf;
        ESP_LOGI(TAG, "STA connected! IP=%s", ip_buf);

        enable_napt_on_interfaces();

        // Trigger immediate background check for blocklist & firmware updates
        if (on_online_) {
            on_online_();
        }
    }
}

NetworkStatus NetManager::get_status() const {
    return status_;
}

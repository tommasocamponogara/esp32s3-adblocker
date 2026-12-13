#pragma once

#include <atomic>
#include <functional>
#include <string>
#include <vector>

#include "config_store.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

struct ScannedNetwork {
    std::string ssid;
    int8_t rssi = -100;
    bool open = false;
    bool enterprise = false;
};

struct NetworkStatus {
    bool sta_connected = false;
    std::string sta_ssid;
    std::string sta_ip;
    bool ap_active = false;
    std::string ap_ip = "192.168.4.1";
    bool usb_ncm_active = false;
    std::string usb_ip = "192.168.5.1";
};

class NetManager {
public:
    using OnlineCallback = std::function<void()>;

    bool init(ConfigStore& cfg_store, OnlineCallback on_online);
    NetworkStatus get_status() const;
    bool is_online() const { return online_.load(std::memory_order_acquire); }

    // Wi-Fi Scanner for Web UI (uses instant cache unless force_refresh=true)
    std::vector<ScannedNetwork> scan_networks(bool force_refresh = false);

    // Connect immediately to a specific saved network (supports WPA2-PSK & WPA2-Enterprise eduroam)
    bool connect_to_network(const SavedWifiNetwork& net);

    // Static callbacks for ESP-IDF event loop
    void handle_wifi_event(int32_t event_id, void* event_data);
    void handle_ip_event(int32_t event_id, void* event_data);

private:
    bool init_wifi(const DeviceConfig& cfg);
    bool init_usb_ncm();
    void configure_dhcp_dns(void* netif_ptr, uint32_t ip_addr_nbo, const char* captive_uri);
    void enable_napt_on_interfaces();
    void init_mdns();

    static void autoconnect_task_entry(void* arg);
    void autoconnect_loop();
    bool try_connect_best_known_network();

    ConfigStore* cfg_store_ = nullptr;
    DeviceConfig cfg_;
    OnlineCallback on_online_;
    mutable SemaphoreHandle_t status_mutex_ = nullptr;
    SemaphoreHandle_t scan_mutex_ = nullptr;
    TaskHandle_t autoconnect_task_ = nullptr;

    NetworkStatus status_;
    std::vector<ScannedNetwork> cached_scan_;
    std::atomic<bool> online_{false};
    std::atomic<bool> connecting_{false};

    void* sta_netif_ = nullptr;
    void* ap_netif_ = nullptr;
    void* usb_netif_ = nullptr;
};

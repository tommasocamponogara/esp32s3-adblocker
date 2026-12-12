#pragma once

#include <functional>
#include <string>

#include "config_store.h"

struct NetworkStatus {
    bool sta_connected = false;
    std::string sta_ip;
    bool ap_active = false;
    std::string ap_ip = "192.168.4.1";
    bool usb_ncm_active = false;
    std::string usb_ip = "192.168.5.1";
};

class NetManager {
public:
    using OnlineCallback = std::function<void()>;

    bool init(const DeviceConfig& cfg, OnlineCallback on_online);
    NetworkStatus get_status() const;

    // Static callbacks for ESP-IDF event loop & TinyUSB
    void handle_wifi_event(int32_t event_id, void* event_data);
    void handle_ip_event(int32_t event_id, void* event_data);

private:
    bool init_wifi(const DeviceConfig& cfg);
    bool init_usb_ncm();
    void configure_dhcp_dns(void* netif_ptr, uint32_t ip_addr_nbo);
    void enable_napt_on_interfaces();
    void init_mdns();

    DeviceConfig cfg_;
    OnlineCallback on_online_;
    NetworkStatus status_;

    void* sta_netif_ = nullptr;
    void* ap_netif_ = nullptr;
    void* usb_netif_ = nullptr;
};

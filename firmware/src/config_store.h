#pragma once

#include <cstdint>
#include <string>
#include <vector>

struct SavedWifiNetwork {
    std::string ssid;
    std::string pass;
    std::string eap_user;  // Optional: set for WPA2-Enterprise / eduroam (PEAP/TTLS)
};

struct DeviceConfig {
    std::string sta_ssid;
    std::string sta_pass;
    std::string ap_ssid;
    std::string ap_pass;
    std::string manifest_url;
    std::string dns_primary;
    std::string dns_secondary;
    bool enable_wifi_ap = true;
    bool enable_usb_ncm = true;
    bool auto_ota_reboot_on_idle = true;
    uint32_t ota_idle_seconds = 60;
};

class ConfigStore {
public:
    bool init();
    DeviceConfig get_config() const;
    bool save_config(const DeviceConfig& cfg);

    // Multi-Wi-Fi saved profiles stored in /littlefs/networks.json (auto-connect + eduroam)
    std::vector<SavedWifiNetwork> get_saved_networks() const;
    bool upsert_saved_network(const SavedWifiNetwork& net);
    bool remove_saved_network(const std::string& ssid);
    bool clear_saved_networks();

    // Local whitelist stored in /littlefs/whitelist.txt
    std::vector<std::string> get_whitelist() const;
    bool add_whitelist_domain(const std::string& domain);
    bool remove_whitelist_domain(const std::string& domain);

    // Persist last applied blocklist version/sha for fast manifest checks
    std::string get_saved_blocklist_sha() const;
    void save_blocklist_sha(const std::string& sha256);

private:
    DeviceConfig cfg_;
    void load_defaults();
    bool load_from_nvs();
    bool write_saved_networks(const std::vector<SavedWifiNetwork>& nets);
};

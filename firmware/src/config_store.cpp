#include "config_store.h"
#include "app_version.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>

#include "esp_log.h"
#include "nvs.h"
#include "nvs_flash.h"

static const char* TAG = "config_store";
static const char* NVS_NS = "adblock_cfg";
static const char* WHITELIST_PATH = "/littlefs/whitelist.txt";

static std::string normalize_local_domain(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (char c : raw) {
        if (std::isspace(static_cast<unsigned char>(c))) {
            continue;
        }
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    while (!out.empty() && out.front() == '.') out.erase(out.begin());
    while (!out.empty() && out.back() == '.') out.pop_back();
    return out;
}

static std::string read_nvs_str(nvs_handle_t h, const char* key, const std::string& fallback) {
    size_t len = 0;
    if (nvs_get_str(h, key, nullptr, &len) != ESP_OK || len == 0) {
        return fallback;
    }
    std::string val(len - 1, '\0');
    if (nvs_get_str(h, key, val.data(), &len) != ESP_OK) {
        return fallback;
    }
    return val;
}

void ConfigStore::load_defaults() {
    cfg_.sta_ssid = "";
    cfg_.sta_pass = "";
    cfg_.ap_ssid = DEFAULT_AP_SSID;
    cfg_.ap_pass = DEFAULT_AP_PASS;
    cfg_.manifest_url = DEFAULT_MANIFEST_URL;
    cfg_.dns_primary = DEFAULT_DNS_PRIMARY;
    cfg_.dns_secondary = DEFAULT_DNS_SECONDARY;
    cfg_.enable_wifi_ap = true;
    cfg_.enable_usb_ncm = true;
    cfg_.auto_ota_reboot_on_idle = true;
    cfg_.ota_idle_seconds = 60;
}

bool ConfigStore::init() {
    load_defaults();
    return load_from_nvs();
}

bool ConfigStore::load_from_nvs() {
    nvs_handle_t h = 0;
    esp_err_t err = nvs_open(NVS_NS, NVS_READONLY, &h);
    if (err != ESP_OK) {
        ESP_LOGI(TAG, "No saved NVS config yet, using defaults");
        return true;
    }

    cfg_.sta_ssid = read_nvs_str(h, "sta_ssid", cfg_.sta_ssid);
    cfg_.sta_pass = read_nvs_str(h, "sta_pass", cfg_.sta_pass);
    cfg_.ap_ssid = read_nvs_str(h, "ap_ssid", cfg_.ap_ssid);
    cfg_.ap_pass = read_nvs_str(h, "ap_pass", cfg_.ap_pass);
    cfg_.manifest_url = read_nvs_str(h, "manifest_url", cfg_.manifest_url);
    cfg_.dns_primary = read_nvs_str(h, "dns_pri", cfg_.dns_primary);
    cfg_.dns_secondary = read_nvs_str(h, "dns_sec", cfg_.dns_secondary);

    uint8_t b = 1;
    if (nvs_get_u8(h, "en_ap", &b) == ESP_OK) cfg_.enable_wifi_ap = (b != 0);
    if (nvs_get_u8(h, "en_usb", &b) == ESP_OK) cfg_.enable_usb_ncm = (b != 0);
    if (nvs_get_u8(h, "ota_idle", &b) == ESP_OK) cfg_.auto_ota_reboot_on_idle = (b != 0);

    uint32_t idle_s = 60;
    if (nvs_get_u32(h, "ota_idle_s", &idle_s) == ESP_OK && idle_s >= 15) {
        cfg_.ota_idle_seconds = idle_s;
    }

    nvs_close(h);
    return true;
}

DeviceConfig ConfigStore::get_config() const {
    return cfg_;
}

bool ConfigStore::save_config(const DeviceConfig& cfg) {
    nvs_handle_t h = 0;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        ESP_LOGE(TAG, "Failed to open NVS for write");
        return false;
    }

    nvs_set_str(h, "sta_ssid", cfg.sta_ssid.c_str());
    nvs_set_str(h, "sta_pass", cfg.sta_pass.c_str());
    nvs_set_str(h, "ap_ssid", cfg.ap_ssid.c_str());
    nvs_set_str(h, "ap_pass", cfg.ap_pass.c_str());
    nvs_set_str(h, "manifest_url", cfg.manifest_url.c_str());
    nvs_set_str(h, "dns_pri", cfg.dns_primary.c_str());
    nvs_set_str(h, "dns_sec", cfg.dns_secondary.c_str());
    nvs_set_u8(h, "en_ap", cfg.enable_wifi_ap ? 1 : 0);
    nvs_set_u8(h, "en_usb", cfg.enable_usb_ncm ? 1 : 0);
    nvs_set_u8(h, "ota_idle", cfg.auto_ota_reboot_on_idle ? 1 : 0);
    nvs_set_u32(h, "ota_idle_s", cfg.ota_idle_seconds);

    esp_err_t err = nvs_commit(h);
    nvs_close(h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "NVS commit failed: %s", esp_err_to_name(err));
        return false;
    }
    cfg_ = cfg;
    return true;
}

std::vector<std::string> ConfigStore::get_whitelist() const {
    std::vector<std::string> list;
    std::ifstream in(WHITELIST_PATH);
    if (!in.is_open()) {
        return list;
    }
    std::string line;
    while (std::getline(in, line)) {
        std::string norm = normalize_local_domain(line);
        if (!norm.empty() && norm[0] != '#') {
            list.push_back(norm);
        }
    }
    return list;
}

bool ConfigStore::add_whitelist_domain(const std::string& domain) {
    std::string norm = normalize_local_domain(domain);
    if (norm.empty() || norm.find('.') == std::string::npos) {
        return false;
    }
    auto list = get_whitelist();
    if (std::find(list.begin(), list.end(), norm) != list.end()) {
        return true;
    }
    list.push_back(norm);

    const char* tmp_path = "/littlefs/whitelist.tmp";
    std::ofstream out(tmp_path, std::ios::trunc);
    if (!out.is_open()) {
        return false;
    }
    for (const auto& d : list) {
        out << d << "\n";
    }
    out.close();
    std::remove(WHITELIST_PATH);
    return std::rename(tmp_path, WHITELIST_PATH) == 0;
}

bool ConfigStore::remove_whitelist_domain(const std::string& domain) {
    std::string norm = normalize_local_domain(domain);
    auto list = get_whitelist();
    auto it = std::remove(list.begin(), list.end(), norm);
    if (it == list.end()) {
        return true;
    }
    list.erase(it, list.end());

    const char* tmp_path = "/littlefs/whitelist.tmp";
    std::ofstream out(tmp_path, std::ios::trunc);
    if (!out.is_open()) {
        return false;
    }
    for (const auto& d : list) {
        out << d << "\n";
    }
    out.close();
    std::remove(WHITELIST_PATH);
    return std::rename(tmp_path, WHITELIST_PATH) == 0;
}

std::string ConfigStore::get_saved_blocklist_sha() const {
    nvs_handle_t h = 0;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) {
        return "";
    }
    std::string sha = read_nvs_str(h, "bl_sha", "");
    nvs_close(h);
    return sha;
}

void ConfigStore::save_blocklist_sha(const std::string& sha256) {
    nvs_handle_t h = 0;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) != ESP_OK) {
        return;
    }
    nvs_set_str(h, "bl_sha", sha256.c_str());
    nvs_commit(h);
    nvs_close(h);
}

#pragma once

#include <atomic>
#include <cstdint>
#include <string>

#include "blocklist_engine.h"
#include "config_store.h"
#include "dns_server.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

struct UpdaterStatus {
    bool checking = false;
    bool ota_pending_reboot = false;
    std::string state_text = "In attesa di rete";
    std::string blocklist_version;
    std::string pending_firmware_version;
    uint64_t last_check_epoch = 0;
};

class Updater {
public:
    Updater(ConfigStore& cfg_store, BlocklistEngine& engine, DnsServer& dns);
    bool start();

    // Called every time IP_EVENT_STA_GOT_IP fires
    void notify_network_connected();
    // Called from Web UI button
    void trigger_manual_check();

    UpdaterStatus get_status() const;

private:
    static void task_entry(void* arg);
    void run_loop();
    void check_and_apply_updates();
    bool download_and_swap_blocklist(const std::string& url, const std::string& expected_sha256);
    bool download_and_stage_ota(const std::string& url, const std::string& new_version);
    static bool is_version_newer(const std::string& remote, const std::string& local);

    ConfigStore& cfg_store_;
    BlocklistEngine& engine_;
    DnsServer& dns_;

    TaskHandle_t task_handle_ = nullptr;
    mutable SemaphoreHandle_t status_mutex_ = nullptr;
    UpdaterStatus status_;
    std::atomic<bool> ota_pending_reboot_{false};
};

#include "app_version.h"
#include "blocklist_engine.h"
#include "board_io.h"
#include "config_store.h"
#include "dns_server.h"
#include "net_manager.h"
#include "updater.h"
#include "web_server.h"

#include "esp_littlefs.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "nvs_flash.h"

static const char* TAG = "main";

static bool mount_littlefs() {
    esp_vfs_littlefs_conf_t conf = {};
    conf.base_path = "/littlefs";
    conf.partition_label = "littlefs";
    conf.format_if_mount_failed = true;
    conf.dont_mount = false;

    esp_err_t ret = esp_vfs_littlefs_register(&conf);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "Failed to mount LittleFS: %s", esp_err_to_name(ret));
        return false;
    }

    size_t total = 0, used = 0;
    if (esp_littlefs_info(conf.partition_label, &total, &used) == ESP_OK) {
        ESP_LOGI(TAG, "LittleFS mounted: total=%u KB, used=%u KB",
                 static_cast<unsigned>(total / 1024), static_cast<unsigned>(used / 1024));
    }
    return true;
}

extern "C" void app_main(void) {
    ESP_LOGI(TAG, "=== ESP32-S3 Universal AdBlocker v%s ===", APP_VERSION);

    // 1. NVS init
    esp_err_t nvs_err = nvs_flash_init();
    if (nvs_err == ESP_ERR_NVS_NO_FREE_PAGES || nvs_err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        nvs_err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(nvs_err);

    // 2. LittleFS mount
    mount_littlefs();

    // 3. Load persistent configuration & whitelist
    static ConfigStore cfg_store;
    cfg_store.init();
    DeviceConfig cfg = cfg_store.get_config();

    // 4. Initialize PSRAM Blocklist Engine & load existing /littlefs/blocklist.bin if present
    static BlocklistEngine blocklist;
    blocklist.init();
    blocklist.set_whitelist(cfg_store.get_whitelist());
    blocklist.reload_from_file("/littlefs/blocklist.bin");

    // 5. Start DNS server (Core 1, high priority)
    static DnsServer dns_server(blocklist, cfg);
    dns_server.start();

    // 6. Start Zero-Downtime Background Updater (Core 0, low priority)
    static Updater updater(cfg_store, blocklist, dns_server);
    updater.start();

    // 7. Start Dual-Mode Networking (Wi-Fi AP/STA NAPT + TinyUSB CDC-NCM NAPT)
    static NetManager net_mgr;
    net_mgr.init(cfg, [&]() {
        // Trigger immediate background check every time the device gains internet access
        updater.notify_network_connected();
    });

    // 8. Start embedded Web UI
    static WebServer web_srv(cfg_store, blocklist, net_mgr, updater);
    web_srv.start();

    // 9. Start onboard RGB status LED (GPIO 48) + BOOT button handler (GPIO 0)
    static BoardIO board_io(cfg_store, blocklist, net_mgr, updater);
    board_io.start();

    // 10. Confirm OTA image valid (cancels automatic bootloader rollback)
    esp_ota_mark_app_valid_cancel_rollback();
    ESP_LOGI(TAG, "System ready! Dual-Mode AdBlocker active.");
}

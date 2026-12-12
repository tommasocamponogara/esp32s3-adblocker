#pragma once

#include "blocklist_engine.h"
#include "config_store.h"
#include "net_manager.h"
#include "updater.h"

// Controls onboard WS2812 RGB status LED (GPIO 48 on ESP32-S3-DevKitC-1 N16R8 Dual Type-C)
// and physical BOOT button (GPIO 0):
//   - Short press (< 3s): toggle 10-minute filter pause
//   - Long press (>= 5s): clear Wi-Fi STA credentials and reboot into setup mode
class BoardIO {
public:
    BoardIO(ConfigStore& cfg_store, BlocklistEngine& engine, NetManager& net, Updater& updater);
    bool start();

private:
    static void task_entry(void* arg);
    void run_loop();
    void set_rgb(uint8_t r, uint8_t g, uint8_t b);

    ConfigStore& cfg_store_;
    BlocklistEngine& engine_;
    NetManager& net_;
    Updater& updater_;
    void* led_strip_ = nullptr;
};

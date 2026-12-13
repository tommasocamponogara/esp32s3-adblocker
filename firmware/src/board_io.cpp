#include "board_io.h"

#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "led_strip.h"

static const char* TAG = "board_io";

#ifndef BOARD_RGB_LED_GPIO
#define BOARD_RGB_LED_GPIO 48
#endif

#ifndef BOARD_BOOT_BTN_GPIO
#define BOARD_BOOT_BTN_GPIO 0
#endif

BoardIO::BoardIO(ConfigStore& cfg_store, BlocklistEngine& engine, NetManager& net, Updater& updater)
    : cfg_store_(cfg_store), engine_(engine), net_(net), updater_(updater) {}

bool BoardIO::start() {
    // Configure BOOT button (GPIO 0, active low with internal pull-up)
    gpio_config_t btn_cfg = {};
    btn_cfg.pin_bit_mask = (1ULL << BOARD_BOOT_BTN_GPIO);
    btn_cfg.mode = GPIO_MODE_INPUT;
    btn_cfg.pull_up_en = GPIO_PULLUP_ENABLE;
    btn_cfg.pull_down_en = GPIO_PULLDOWN_DISABLE;
    btn_cfg.intr_type = GPIO_INTR_DISABLE;
    gpio_config(&btn_cfg);

    // Configure onboard WS2812 RGB LED (GPIO 48) via RMT peripheral
    led_strip_config_t strip_cfg = {};
    strip_cfg.strip_gpio_num = BOARD_RGB_LED_GPIO;
    strip_cfg.max_leds = 1;
    strip_cfg.led_pixel_format = LED_PIXEL_FORMAT_GRB;
    strip_cfg.led_model = LED_MODEL_WS2812;
    strip_cfg.flags.invert_out = false;

    led_strip_rmt_config_t rmt_cfg = {};
    rmt_cfg.clk_src = RMT_CLK_SRC_DEFAULT;
    rmt_cfg.resolution_hz = 10 * 1000 * 1000;  // 10 MHz
    rmt_cfg.flags.with_dma = false;

    led_strip_handle_t strip = nullptr;
    if (led_strip_new_rmt_device(&strip_cfg, &rmt_cfg, &strip) == ESP_OK) {
        led_strip_ = strip;
        set_rgb(0, 0, 18);  // Dim blue on boot
        ESP_LOGI(TAG, "Onboard RGB LED initialized on GPIO %d", BOARD_RGB_LED_GPIO);
    } else {
        ESP_LOGW(TAG, "RGB LED init skipped (GPIO %d unavailable)", BOARD_RGB_LED_GPIO);
    }

    BaseType_t ok = xTaskCreatePinnedToCore(
        &BoardIO::task_entry, "board_io", 3072, this, tskIDLE_PRIORITY + 1, nullptr, 0);
    return ok == pdPASS;
}

void BoardIO::set_rgb(uint8_t r, uint8_t g, uint8_t b) {
    if (!led_strip_) return;
    auto strip = static_cast<led_strip_handle_t>(led_strip_);
    led_strip_set_pixel(strip, 0, r, g, b);
    led_strip_refresh(strip);
}

void BoardIO::task_entry(void* arg) {
    static_cast<BoardIO*>(arg)->run_loop();
}

void BoardIO::run_loop() {
    bool btn_was_down = false;
    int64_t btn_down_since_us = 0;
    uint32_t tick = 0;

    while (true) {
        // 1. Poll physical BOOT button (GPIO 0, active LOW)
        bool btn_down = (gpio_get_level(static_cast<gpio_num_t>(BOARD_BOOT_BTN_GPIO)) == 0);
        int64_t now_us = esp_timer_get_time();

        if (btn_down && !btn_was_down) {
            btn_was_down = true;
            btn_down_since_us = now_us;
        } else if (btn_down && btn_was_down) {
            // Long press >= 5 seconds -> flash red & reset Wi-Fi STA credentials
            if ((now_us - btn_down_since_us) >= 5000000LL) {
                ESP_LOGW(TAG, "BOOT button held 5s -> clearing Wi-Fi STA credentials and rebooting!");
                for (int i = 0; i < 6; ++i) {
                    set_rgb((i % 2) ? 40 : 0, 0, 0);
                    vTaskDelay(pdMS_TO_TICKS(120));
                }
                DeviceConfig cfg = cfg_store_.get_config();
                cfg.sta_ssid.clear();
                cfg.sta_pass.clear();
                cfg_store_.save_config(cfg);
                cfg_store_.clear_saved_networks();
                esp_restart();
            }
        } else if (!btn_down && btn_was_down) {
            int64_t held_ms = (now_us - btn_down_since_us) / 1000LL;
            btn_was_down = false;
            if (held_ms >= 80 && held_ms < 3000) {
                if (engine_.is_paused()) {
                    engine_.pause_for_seconds(0);
                    ESP_LOGI(TAG, "BOOT button -> Filter RESUMED");
                } else {
                    engine_.pause_for_seconds(600);
                    ESP_LOGI(TAG, "BOOT button -> Filter PAUSED for 10 min");
                }
            }
        }

        // 2. Update RGB status LED (kept dim so it is pleasant on a desk / behind a TV)
        auto ns = net_.get_status();
        auto us = updater_.get_status();
        bool blink_on = ((tick / 5) % 2) == 0;  // ~500ms phase

        if (us.checking) {
            // Cyan/purple pulse while updating blocklist or OTA in background (zero downtime)
            set_rgb(blink_on ? 12 : 0, blink_on ? 0 : 14, 22);
        } else if (engine_.is_paused()) {
            // Warm yellow while paused for 10 min
            set_rgb(20, 14, 0);
        } else if (us.ota_pending_reboot) {
            // Slow green blink when OTA is staged and waiting for idle window
            set_rgb(0, blink_on ? 20 : 3, 0);
        } else if (!ns.sta_connected) {
            // Blue while waiting for home Wi-Fi setup/connection
            set_rgb(0, 4, 18);
        } else {
            // Steady dim green: online & protecting
            set_rgb(0, 14, 0);
        }

        tick++;
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

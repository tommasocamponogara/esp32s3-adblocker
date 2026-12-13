#ifndef MBEDTLS_CONFIG_FILE
#define MBEDTLS_CONFIG_FILE "mbedtls/esp_config.h"
#endif

#include "updater.h"
#include "app_version.h"

#include <cstdio>
#include <cstring>
#include <sstream>
#include <vector>

#include "cJSON.h"
#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_https_ota.h"
#include "esp_log.h"
#include "esp_system.h"
#include "mbedtls/sha256.h"
#ifdef CONFIG_MBEDTLS_HARDWARE_SHA
static_assert(sizeof(mbedtls_sha256_context) >= 116,
              "MBEDTLS_SHA256_ALT must be active to match libmbedcrypto ABI");
#endif

static const char* TAG = "updater";
static constexpr uint32_t NOTIFY_NET_CONNECTED = (1U << 0);
static constexpr uint32_t NOTIFY_MANUAL = (1U << 1);
static constexpr uint32_t PERIODIC_CHECK_MS = 6U * 3600U * 1000U;  // 6 hours fallback
static constexpr const char* BLOCKLIST_FINAL_PATH = "/littlefs/blocklist.bin";
static constexpr const char* BLOCKLIST_TMP_PATH = "/littlefs/blocklist.tmp";

Updater::Updater(ConfigStore& cfg_store, BlocklistEngine& engine, DnsServer& dns)
    : cfg_store_(cfg_store), engine_(engine), dns_(dns) {
    status_mutex_ = xSemaphoreCreateMutex();
}

bool Updater::start() {
    // Low-priority task on Core 0 so Core 1 DNS UDP server stays completely unaffected
    BaseType_t ok = xTaskCreatePinnedToCore(
        &Updater::task_entry, "updater_task", 10240, this, tskIDLE_PRIORITY + 2, &task_handle_, 0);
    return ok == pdPASS;
}

void Updater::notify_network_connected() {
    if (task_handle_) {
        xTaskNotify(task_handle_, NOTIFY_NET_CONNECTED, eSetBits);
    }
}

void Updater::trigger_manual_check() {
    if (task_handle_) {
        xTaskNotify(task_handle_, NOTIFY_MANUAL, eSetBits);
    }
}

UpdaterStatus Updater::get_status() const {
    UpdaterStatus copy;
    if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
    copy = status_;
    if (status_mutex_) xSemaphoreGive(status_mutex_);
    copy.ota_pending_reboot = ota_pending_reboot_.load(std::memory_order_acquire);
    return copy;
}

void Updater::task_entry(void* arg) {
    static_cast<Updater*>(arg)->run_loop();
}

bool Updater::is_version_newer(const std::string& remote, const std::string& local) {
    auto parse = [](const std::string& s) {
        std::vector<int> nums(3, 0);
        std::stringstream ss(s);
        std::string item;
        size_t i = 0;
        while (std::getline(ss, item, '.') && i < 3) {
            nums[i++] = std::atoi(item.c_str());
        }
        return nums;
    };
    auto r = parse(remote);
    auto l = parse(local);
    for (size_t i = 0; i < 3; ++i) {
        if (r[i] != l[i]) return r[i] > l[i];
    }
    return false;
}

static std::string bytes_to_hex(const uint8_t* data, size_t len) {
    static const char* HEX = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(HEX[(data[i] >> 4) & 0xF]);
        out.push_back(HEX[data[i] & 0xF]);
    }
    return out;
}

static bool open_following_redirects(esp_http_client_handle_t client, int max_hops = 5) {
    for (int hop = 0; hop <= max_hops; ++hop) {
        esp_err_t err = esp_http_client_open(client, 0);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "HTTPS open failed: %s", esp_err_to_name(err));
            return false;
        }
        esp_http_client_fetch_headers(client);
        int status = esp_http_client_get_status_code(client);
        if (status == 200) {
            return true;
        }
        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
            esp_http_client_flush_response(client, nullptr);
            if (esp_http_client_set_redirection(client) != ESP_OK) {
                ESP_LOGW(TAG, "Failed to follow HTTP %d redirect", status);
                return false;
            }
            esp_http_client_close(client);
            continue;
        }
        ESP_LOGW(TAG, "Unexpected HTTP status %d", status);
        return false;
    }
    ESP_LOGW(TAG, "Too many HTTP redirects");
    return false;
}

static bool http_get_string(const std::string& url, std::string& out_body, size_t max_bytes = 8192) {
    esp_http_client_config_t cfg = {};
    cfg.url = url.c_str();
    cfg.crt_bundle_attach = esp_crt_bundle_attach;
    cfg.timeout_ms = 15000;
    cfg.buffer_size = 4096;
    cfg.buffer_size_tx = 2048;
    cfg.max_redirection_count = 5;

    esp_http_client_handle_t client = esp_http_client_init(&cfg);
    if (!client) return false;

    if (!open_following_redirects(client)) {
        esp_http_client_close(client);
        esp_http_client_cleanup(client);
        return false;
    }

    int content_len = esp_http_client_get_content_length(client);
    if (content_len > 0 && static_cast<size_t>(content_len) > max_bytes) {
        ESP_LOGW(TAG, "Manifest too large (%d bytes)", content_len);
        esp_http_client_close(client);
        esp_http_client_cleanup(client);
        return false;
    }

    out_body.clear();
    char buf[512];
    while (true) {
        int r = esp_http_client_read(client, buf, sizeof(buf));
        if (r < 0) {
            esp_http_client_close(client);
            esp_http_client_cleanup(client);
            return false;
        }
        if (r == 0) break;
        if (out_body.size() + static_cast<size_t>(r) > max_bytes) break;
        out_body.append(buf, static_cast<size_t>(r));
        vTaskDelay(1);
    }

    esp_http_client_close(client);
    esp_http_client_cleanup(client);
    return !out_body.empty();
}

bool Updater::download_and_swap_blocklist(const std::string& url, const std::string& expected_sha256) {
    ESP_LOGI(TAG, "Downloading new blocklist in background: %s", url.c_str());

    esp_http_client_config_t cfg = {};
    cfg.url = url.c_str();
    cfg.crt_bundle_attach = esp_crt_bundle_attach;
    cfg.timeout_ms = 20000;
    cfg.buffer_size = 4096;
    cfg.buffer_size_tx = 2048;
    cfg.max_redirection_count = 5;

    esp_http_client_handle_t client = esp_http_client_init(&cfg);
    if (!client) return false;

    if (!open_following_redirects(client)) {
        esp_http_client_close(client);
        esp_http_client_cleanup(client);
        return false;
    }

    FILE* f = std::fopen(BLOCKLIST_TMP_PATH, "wb");
    if (!f) {
        ESP_LOGE(TAG, "Cannot open %s for writing", BLOCKLIST_TMP_PATH);
        esp_http_client_close(client);
        esp_http_client_cleanup(client);
        return false;
    }

    mbedtls_sha256_context sha_ctx;
    mbedtls_sha256_init(&sha_ctx);
    mbedtls_sha256_starts(&sha_ctx, 0);

    uint8_t chunk[4096];
    bool io_ok = true;
    while (true) {
        int r = esp_http_client_read(client, reinterpret_cast<char*>(chunk), sizeof(chunk));
        if (r < 0) {
            io_ok = false;
            break;
        }
        if (r == 0) break;
        if (std::fwrite(chunk, 1, static_cast<size_t>(r), f) != static_cast<size_t>(r)) {
            io_ok = false;
            break;
        }
        mbedtls_sha256_update(&sha_ctx, chunk, static_cast<size_t>(r));
        // Yield every 4KB chunk so DNS & NAT traffic stays smooth
        vTaskDelay(1);
    }

    std::fclose(f);
    esp_http_client_close(client);
    esp_http_client_cleanup(client);

    uint8_t digest[32] = {0};
    mbedtls_sha256_finish(&sha_ctx, digest);
    mbedtls_sha256_free(&sha_ctx);

    if (!io_ok) {
        std::remove(BLOCKLIST_TMP_PATH);
        return false;
    }

    std::string actual_sha = bytes_to_hex(digest, 32);
    if (!expected_sha256.empty() && actual_sha != expected_sha256) {
        ESP_LOGE(TAG, "Blocklist file SHA-256 mismatch (got=%s expected=%s)",
                 actual_sha.c_str(), expected_sha256.c_str());
        std::remove(BLOCKLIST_TMP_PATH);
        return false;
    }

    // Zero-downtime hot-swap into PSRAM BEFORE replacing final file on flash
    if (!engine_.reload_from_file(BLOCKLIST_TMP_PATH)) {
        ESP_LOGE(TAG, "Hot-swap PSRAM validation failed; keeping previous blocklist active");
        std::remove(BLOCKLIST_TMP_PATH);
        return false;
    }

    // Atomic file promotion on LittleFS
    std::remove(BLOCKLIST_FINAL_PATH);
    if (std::rename(BLOCKLIST_TMP_PATH, BLOCKLIST_FINAL_PATH) != 0) {
        ESP_LOGW(TAG, "Rename failed; PSRAM is updated but flash rename errored");
    }
    cfg_store_.save_blocklist_sha(actual_sha);
    ESP_LOGI(TAG, "Blocklist updated cleanly with zero downtime!");
    return true;
}

bool Updater::download_and_stage_ota(const std::string& url, const std::string& new_version) {
    ESP_LOGI(TAG, "Starting background OTA download for firmware v%s ...", new_version.c_str());

    esp_http_client_config_t http_cfg = {};
    http_cfg.url = url.c_str();
    http_cfg.crt_bundle_attach = esp_crt_bundle_attach;
    http_cfg.timeout_ms = 20000;
    http_cfg.buffer_size = 4096;
    http_cfg.buffer_size_tx = 2048;
    http_cfg.max_redirection_count = 5;
    http_cfg.keep_alive_enable = true;

    esp_https_ota_config_t ota_cfg = {};
    ota_cfg.http_config = &http_cfg;

    esp_https_ota_handle_t ota_handle = nullptr;
    if (esp_https_ota_begin(&ota_cfg, &ota_handle) != ESP_OK) {
        ESP_LOGE(TAG, "esp_https_ota_begin failed");
        return false;
    }

    esp_err_t err = ESP_OK;
    while (true) {
        err = esp_https_ota_perform(ota_handle);
        if (err != ESP_ERR_HTTPS_OTA_IN_PROGRESS) {
            break;
        }
        // Yield between flash writes so DNS & NAT remain responsive
        vTaskDelay(2);
    }

    if (err != ESP_OK || !esp_https_ota_is_complete_data_received(ota_handle)) {
        ESP_LOGE(TAG, "Background OTA transfer failed: %s", esp_err_to_name(err));
        esp_https_ota_abort(ota_handle);
        return false;
    }

    err = esp_https_ota_finish(ota_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_https_ota_finish failed: %s", esp_err_to_name(err));
        return false;
    }

    ota_pending_reboot_.store(true, std::memory_order_release);
    if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
    status_.pending_firmware_version = new_version;
    status_.state_text = "OTA pronto (in attesa di inattivita o riavvio manuale)";
    if (status_mutex_) xSemaphoreGive(status_mutex_);

    ESP_LOGI(TAG, "OTA v%s staged on inactive partition! Traffic continues uninterrupted.", new_version.c_str());
    return true;
}

void Updater::check_and_apply_updates() {
    DeviceConfig cfg = cfg_store_.get_config();
    if (cfg.manifest_url.empty() || cfg.manifest_url.find("OWNER/REPO") != std::string::npos) {
        if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
        status_.state_text = "Configura URL manifest.json nella Web UI";
        if (status_mutex_) xSemaphoreGive(status_mutex_);
        return;
    }

    if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
    status_.checking = true;
    status_.state_text = "Controllo aggiornamenti...";
    if (status_mutex_) xSemaphoreGive(status_mutex_);

    std::string body;
    if (!http_get_string(cfg.manifest_url, body)) {
        if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
        status_.checking = false;
        status_.state_text = "Errore controllo manifest (rete/URL)";
        if (status_mutex_) xSemaphoreGive(status_mutex_);
        return;
    }

    cJSON* root = cJSON_Parse(body.c_str());
    if (!root) {
        if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
        status_.checking = false;
        status_.state_text = "Manifest JSON non valido";
        if (status_mutex_) xSemaphoreGive(status_mutex_);
        return;
    }

    // 1. Check blocklist update
    bool blocklist_failed = false;
    cJSON* bl = cJSON_GetObjectItem(root, "blocklist");
    if (cJSON_IsObject(bl)) {
        const char* bl_ver = cJSON_GetStringValue(cJSON_GetObjectItem(bl, "version"));
        const char* bl_sha = cJSON_GetStringValue(cJSON_GetObjectItem(bl, "sha256"));
        const char* bl_url = cJSON_GetStringValue(cJSON_GetObjectItem(bl, "url"));

        std::string saved_sha = cfg_store_.get_saved_blocklist_sha();
        if (bl_url && bl_url[0] != '\0' && (!bl_sha || saved_sha != bl_sha)) {
            if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
            status_.state_text = "Download nuova blocklist in background...";
            if (status_mutex_) xSemaphoreGive(status_mutex_);

            if (download_and_swap_blocklist(bl_url, bl_sha ? bl_sha : "")) {
                if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
                status_.blocklist_version = bl_ver ? bl_ver : "";
                if (status_mutex_) xSemaphoreGive(status_mutex_);
            } else {
                blocklist_failed = true;
            }
        } else if (bl_ver) {
            if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
            status_.blocklist_version = bl_ver;
            if (status_mutex_) xSemaphoreGive(status_mutex_);
        }
    }

    // 2. Check firmware OTA update (only if not already staged)
    cJSON* fw = cJSON_GetObjectItem(root, "firmware");
    if (!ota_pending_reboot_.load(std::memory_order_acquire) && cJSON_IsObject(fw)) {
        const char* fw_ver = cJSON_GetStringValue(cJSON_GetObjectItem(fw, "version"));
        const char* fw_url = cJSON_GetStringValue(cJSON_GetObjectItem(fw, "url"));
        if (fw_ver && fw_url && fw_url[0] != '\0' && is_version_newer(fw_ver, APP_VERSION)) {
            if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
            status_.state_text = std::string("Download firmware OTA v") + fw_ver + " in background...";
            if (status_mutex_) xSemaphoreGive(status_mutex_);
            download_and_stage_ota(fw_url, fw_ver);
        }
    }

    cJSON_Delete(root);

    if (status_mutex_) xSemaphoreTake(status_mutex_, portMAX_DELAY);
    status_.checking = false;
    if (!ota_pending_reboot_.load(std::memory_order_acquire)) {
        status_.state_text = blocklist_failed ? "Errore aggiornamento lista (riprova)" : "Aggiornato";
    }
    if (status_mutex_) xSemaphoreGive(status_mutex_);
}

void Updater::run_loop() {
    uint32_t elapsed_ms = 0;
    constexpr uint32_t POLL_SLICE_MS = 10000;  // 10s slice for idle OTA reboot monitoring

    while (true) {
        uint32_t notified = 0;
        xTaskNotifyWait(0, UINT32_MAX, &notified, pdMS_TO_TICKS(POLL_SLICE_MS));

        if (notified & NOTIFY_NET_CONNECTED) {
            // Brief settle delay after DHCP/GOT_IP so client traffic gets priority first
            vTaskDelay(pdMS_TO_TICKS(5000));
            check_and_apply_updates();
            elapsed_ms = 0;
        } else if (notified & NOTIFY_MANUAL) {
            check_and_apply_updates();
            elapsed_ms = 0;
        } else {
            elapsed_ms += POLL_SLICE_MS;
            if (elapsed_ms >= PERIODIC_CHECK_MS) {
                check_and_apply_updates();
                elapsed_ms = 0;
            }
        }

        // Apply staged OTA reboot ONLY when DNS traffic is idle (never mid-session)
        if (ota_pending_reboot_.load(std::memory_order_acquire)) {
            DeviceConfig cfg = cfg_store_.get_config();
            if (cfg.auto_ota_reboot_on_idle &&
                dns_.seconds_since_last_query() >= cfg.ota_idle_seconds) {
                ESP_LOGI(TAG, "Network idle for %us -> rebooting to apply staged OTA!",
                         static_cast<unsigned>(cfg.ota_idle_seconds));
                vTaskDelay(pdMS_TO_TICKS(500));
                esp_restart();
            }
        }
    }
}

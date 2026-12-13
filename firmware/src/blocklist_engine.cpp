#ifndef MBEDTLS_CONFIG_FILE
#define MBEDTLS_CONFIG_FILE "mbedtls/esp_config.h"
#endif

#include "blocklist_engine.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "mbedtls/sha256.h"
#ifdef CONFIG_MBEDTLS_HARDWARE_SHA
static_assert(sizeof(mbedtls_sha256_context) >= 116,
              "MBEDTLS_SHA256_ALT must be active to match libmbedcrypto ABI");
#endif

static const char* TAG = "blocklist_engine";

BlocklistEngine::BlocklistEngine() = default;

BlocklistEngine::~BlocklistEngine() {
    if (active_buf_) {
        if (active_buf_->hashes) {
            heap_caps_free(active_buf_->hashes);
        }
        delete active_buf_;
    }
    if (swap_mutex_) vSemaphoreDelete(swap_mutex_);
    if (lru_mutex_) vSemaphoreDelete(lru_mutex_);
    if (wl_mutex_) vSemaphoreDelete(wl_mutex_);
}

bool BlocklistEngine::init() {
    swap_mutex_ = xSemaphoreCreateMutex();
    lru_mutex_ = xSemaphoreCreateMutex();
    wl_mutex_ = xSemaphoreCreateMutex();
    return swap_mutex_ && lru_mutex_ && wl_mutex_;
}

BlocklistEngine::Buffer* BlocklistEngine::acquire_active_buffer() {
    if (single_buf_reloading_.load(std::memory_order_acquire)) {
        return nullptr;
    }
    xSemaphoreTake(swap_mutex_, portMAX_DELAY);
    Buffer* buf = active_buf_;
    if (buf) {
        buf->readers.fetch_add(1, std::memory_order_acq_rel);
    }
    xSemaphoreGive(swap_mutex_);
    return buf;
}

void BlocklistEngine::release_buffer(Buffer* buf) {
    if (buf) {
        buf->readers.fetch_sub(1, std::memory_order_acq_rel);
    }
}

bool BlocklistEngine::read_and_verify_file(const char* path, adblock::BlocklistHeader& hdr, uint64_t* dst_hashes) {
    FILE* f = std::fopen(path, "rb");
    if (!f) {
        ESP_LOGW(TAG, "Cannot open blocklist file: %s", path);
        return false;
    }

    if (std::fread(&hdr, 1, sizeof(hdr), f) != sizeof(hdr)) {
        ESP_LOGE(TAG, "Failed to read blocklist header");
        std::fclose(f);
        return false;
    }
    if (!adblock::validate_header_basic(hdr)) {
        ESP_LOGE(TAG, "Invalid blocklist header (magic/version/count)");
        std::fclose(f);
        return false;
    }

    const size_t payload_bytes = static_cast<size_t>(hdr.domain_count) * sizeof(uint64_t);
    mbedtls_sha256_context sha_ctx;
    mbedtls_sha256_init(&sha_ctx);
    mbedtls_sha256_starts(&sha_ctx, 0);

    uint8_t* out_ptr = reinterpret_cast<uint8_t*>(dst_hashes);
    size_t remaining = payload_bytes;
    constexpr size_t CHUNK = 8192;
    while (remaining > 0) {
        size_t to_read = remaining < CHUNK ? remaining : CHUNK;
        size_t got = std::fread(out_ptr, 1, to_read, f);
        if (got != to_read) {
            ESP_LOGE(TAG, "Truncated blocklist payload (remaining=%u)", static_cast<unsigned>(remaining));
            mbedtls_sha256_free(&sha_ctx);
            std::fclose(f);
            return false;
        }
        mbedtls_sha256_update(&sha_ctx, out_ptr, got);
        out_ptr += got;
        remaining -= got;
        // Yield periodically so high-priority DNS & Wi-Fi tasks never starve
        vTaskDelay(1);
    }
    std::fclose(f);

    uint8_t computed_sha[32] = {0};
    mbedtls_sha256_finish(&sha_ctx, computed_sha);
    mbedtls_sha256_free(&sha_ctx);

    if (std::memcmp(computed_sha, hdr.payload_sha256, 32) != 0) {
        ESP_LOGE(TAG, "Blocklist SHA-256 verification FAILED");
        return false;
    }
    return true;
}

bool BlocklistEngine::reload_from_file(const char* path) {
    // Peek header first to know exact memory requirement
    FILE* f = std::fopen(path, "rb");
    if (!f) {
        ESP_LOGW(TAG, "Blocklist not present at %s (running empty until first sync)", path);
        return false;
    }
    adblock::BlocklistHeader peek_hdr{};
    size_t n = std::fread(&peek_hdr, 1, sizeof(peek_hdr), f);
    std::fclose(f);
    if (n != sizeof(peek_hdr) || !adblock::validate_header_basic(peek_hdr)) {
        ESP_LOGE(TAG, "Invalid header in %s", path);
        return false;
    }

    const size_t needed_bytes = static_cast<size_t>(peek_hdr.domain_count) * sizeof(uint64_t);
    const size_t largest_psram = heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM);
    const bool can_double_buffer = (largest_psram >= needed_bytes + (256 * 1024));

    if (can_double_buffer) {
        // ZERO-DOWNTIME DOUBLE-BUFFERING PATH (e.g. 8MB PSRAM boards)
        uint64_t* new_hashes = static_cast<uint64_t*>(
            heap_caps_malloc(needed_bytes > 0 ? needed_bytes : 8, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
        if (!new_hashes) {
            ESP_LOGE(TAG, "PSRAM alloc failed for %u bytes", static_cast<unsigned>(needed_bytes));
            return false;
        }

        adblock::BlocklistHeader verified_hdr{};
        if (!read_and_verify_file(path, verified_hdr, new_hashes)) {
            heap_caps_free(new_hashes);
            return false;
        }

        Buffer* new_buf = new Buffer();
        new_buf->hashes = new_hashes;
        new_buf->count = verified_hdr.domain_count;
        new_buf->timestamp = verified_hdr.timestamp;

        // Atomic swap under short mutex
        xSemaphoreTake(swap_mutex_, portMAX_DELAY);
        Buffer* old_buf = active_buf_;
        active_buf_ = new_buf;
        xSemaphoreGive(swap_mutex_);

        // Flush LRU cache so newly blocked/unblocked domains take effect immediately
        xSemaphoreTake(lru_mutex_, portMAX_DELAY);
        lru_.clear();
        xSemaphoreGive(lru_mutex_);

        // Wait for any in-flight DNS reader to finish using old_buf (microseconds)
        if (old_buf) {
            while (old_buf->readers.load(std::memory_order_acquire) > 0) {
                vTaskDelay(1);
            }
            if (old_buf->hashes) heap_caps_free(old_buf->hashes);
            delete old_buf;
        }

        ESP_LOGI(TAG, "Hot-swapped blocklist (zero-downtime double-buffer): %u domains",
                 static_cast<unsigned>(new_buf->count));
        return true;
    }

    // ADAPTIVE SINGLE-BUFFER FALLBACK (e.g. 2MB PSRAM boards)
    // DNS queries gracefully allow-through / use LRU while swapping (~150 ms) without dropping packets.
    ESP_LOGI(TAG, "Tight PSRAM (%u free) -> adaptive reload for %u bytes",
             static_cast<unsigned>(largest_psram), static_cast<unsigned>(needed_bytes));

    single_buf_reloading_.store(true, std::memory_order_release);

    xSemaphoreTake(swap_mutex_, portMAX_DELAY);
    Buffer* old_buf = active_buf_;
    active_buf_ = nullptr;
    xSemaphoreGive(swap_mutex_);

    if (old_buf) {
        while (old_buf->readers.load(std::memory_order_acquire) > 0) {
            vTaskDelay(1);
        }
        if (old_buf->hashes) heap_caps_free(old_buf->hashes);
        delete old_buf;
    }

    uint64_t* new_hashes = static_cast<uint64_t*>(
        heap_caps_malloc(needed_bytes > 0 ? needed_bytes : 8, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (!new_hashes) {
        ESP_LOGE(TAG, "PSRAM alloc failed in adaptive path");
        single_buf_reloading_.store(false, std::memory_order_release);
        return false;
    }

    adblock::BlocklistHeader verified_hdr{};
    if (!read_and_verify_file(path, verified_hdr, new_hashes)) {
        heap_caps_free(new_hashes);
        single_buf_reloading_.store(false, std::memory_order_release);
        return false;
    }

    Buffer* new_buf = new Buffer();
    new_buf->hashes = new_hashes;
    new_buf->count = verified_hdr.domain_count;
    new_buf->timestamp = verified_hdr.timestamp;

    xSemaphoreTake(swap_mutex_, portMAX_DELAY);
    active_buf_ = new_buf;
    xSemaphoreGive(swap_mutex_);

    xSemaphoreTake(lru_mutex_, portMAX_DELAY);
    lru_.clear();
    xSemaphoreGive(lru_mutex_);

    single_buf_reloading_.store(false, std::memory_order_release);
    ESP_LOGI(TAG, "Reloaded blocklist (adaptive path): %u domains", static_cast<unsigned>(new_buf->count));
    return true;
}

void BlocklistEngine::set_whitelist(const std::vector<std::string>& domains) {
    std::vector<uint64_t> hashes;
    hashes.reserve(domains.size());
    for (const auto& d : domains) {
        hashes.push_back(adblock::fnv1a_64_lower(d));
    }
    std::sort(hashes.begin(), hashes.end());
    hashes.erase(std::unique(hashes.begin(), hashes.end()), hashes.end());

    xSemaphoreTake(wl_mutex_, portMAX_DELAY);
    whitelist_hashes_ = std::move(hashes);
    xSemaphoreGive(wl_mutex_);

    xSemaphoreTake(lru_mutex_, portMAX_DELAY);
    lru_.clear();
    xSemaphoreGive(lru_mutex_);
}

void BlocklistEngine::pause_for_seconds(uint32_t seconds) {
    if (seconds == 0) {
        pause_until_us_.store(0, std::memory_order_release);
    } else {
        int64_t until = esp_timer_get_time() + static_cast<int64_t>(seconds) * 1000000LL;
        pause_until_us_.store(until, std::memory_order_release);
    }
}

bool BlocklistEngine::is_paused() const {
    int64_t until = pause_until_us_.load(std::memory_order_acquire);
    return until > 0 && esp_timer_get_time() < until;
}

uint32_t BlocklistEngine::pause_remaining_seconds() const {
    int64_t until = pause_until_us_.load(std::memory_order_acquire);
    int64_t now = esp_timer_get_time();
    if (until <= now) return 0;
    return static_cast<uint32_t>((until - now) / 1000000LL);
}

bool BlocklistEngine::should_block(std::string_view domain) {
    total_queries_.fetch_add(1, std::memory_order_relaxed);

    if (domain.empty() || is_paused()) {
        return false;
    }

    // 1. Check local whitelist (domain or any parent)
    xSemaphoreTake(wl_mutex_, portMAX_DELAY);
    bool whitelisted = adblock::match_domain_or_parent(
        whitelist_hashes_.data(), static_cast<uint32_t>(whitelist_hashes_.size()), domain);
    xSemaphoreGive(wl_mutex_);
    if (whitelisted) {
        return false;
    }

    // 2. Check 512-entry LRU cache in internal RAM
    const uint64_t full_hash = adblock::fnv1a_64_lower(domain);
    bool cached_blocked = false;
    xSemaphoreTake(lru_mutex_, portMAX_DELAY);
    bool hit = lru_.get(full_hash, cached_blocked);
    xSemaphoreGive(lru_mutex_);
    if (hit) {
        cache_hits_.fetch_add(1, std::memory_order_relaxed);
        if (cached_blocked) {
            blocked_queries_.fetch_add(1, std::memory_order_relaxed);
        }
        return cached_blocked;
    }

    // 3. Binary search in PSRAM (with subdomain walking)
    bool blocked = false;
    Buffer* buf = acquire_active_buffer();
    if (buf) {
        blocked = adblock::match_domain_or_parent(buf->hashes, buf->count, domain);
        release_buffer(buf);

        // Cache result in LRU
        xSemaphoreTake(lru_mutex_, portMAX_DELAY);
        lru_.put(full_hash, blocked);
        xSemaphoreGive(lru_mutex_);
    }

    if (blocked) {
        blocked_queries_.fetch_add(1, std::memory_order_relaxed);
    }
    return blocked;
}

BlocklistStats BlocklistEngine::get_stats() const {
    BlocklistStats st{};
    xSemaphoreTake(swap_mutex_, portMAX_DELAY);
    if (active_buf_) {
        st.domain_count = active_buf_->count;
        st.timestamp = active_buf_->timestamp;
    }
    xSemaphoreGive(swap_mutex_);

    st.total_queries = total_queries_.load(std::memory_order_relaxed);
    st.blocked_queries = blocked_queries_.load(std::memory_order_relaxed);
    st.cache_hits = cache_hits_.load(std::memory_order_relaxed);
    st.paused = is_paused();
    st.pause_remaining_sec = pause_remaining_seconds();
    st.double_buffer_supported = (heap_caps_get_total_size(MALLOC_CAP_SPIRAM) >= 4 * 1024 * 1024);
    return st;
}

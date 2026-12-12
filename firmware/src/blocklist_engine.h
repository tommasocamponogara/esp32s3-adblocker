#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "blocklist_core.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

struct BlocklistStats {
    uint32_t domain_count = 0;
    uint64_t timestamp = 0;
    uint64_t total_queries = 0;
    uint64_t blocked_queries = 0;
    uint64_t cache_hits = 0;
    bool paused = false;
    uint32_t pause_remaining_sec = 0;
    bool double_buffer_supported = false;
};

class BlocklistEngine {
public:
    BlocklistEngine();
    ~BlocklistEngine();

    bool init();

    // Zero-downtime hot-swap loader from LittleFS file (verifies header + SHA-256).
    bool reload_from_file(const char* path);

    // Fast DNS lookup: checks pause, whitelist, 512-entry LRU, and PSRAM binary search.
    bool should_block(std::string_view domain);

    // Whitelist management (mirrors ConfigStore list in memory as sorted hashes)
    void set_whitelist(const std::vector<std::string>& domains);

    // Temporary pause (e.g., 10 minutes = 600s; 0 resumes immediately)
    void pause_for_seconds(uint32_t seconds);
    bool is_paused() const;
    uint32_t pause_remaining_seconds() const;

    BlocklistStats get_stats() const;

private:
    struct Buffer {
        uint64_t* hashes = nullptr;
        uint32_t count = 0;
        uint64_t timestamp = 0;
        std::atomic<uint32_t> readers{0};
    };

    Buffer* acquire_active_buffer();
    void release_buffer(Buffer* buf);
    bool read_and_verify_file(const char* path, adblock::BlocklistHeader& hdr, uint64_t* dst_hashes);

    SemaphoreHandle_t swap_mutex_ = nullptr;
    SemaphoreHandle_t lru_mutex_ = nullptr;
    SemaphoreHandle_t wl_mutex_ = nullptr;

    Buffer* active_buf_ = nullptr;
    std::atomic<bool> single_buf_reloading_{false};

    adblock::DnsLruCache lru_;
    std::vector<uint64_t> whitelist_hashes_;

    std::atomic<int64_t> pause_until_us_{0};
    std::atomic<uint64_t> total_queries_{0};
    std::atomic<uint64_t> blocked_queries_{0};
    std::atomic<uint64_t> cache_hits_{0};
};

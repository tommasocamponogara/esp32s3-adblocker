#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace adblock {

static constexpr uint64_t FNV1A_64_OFFSET_BASIS = 0xCBF29CE484222325ULL;
static constexpr uint64_t FNV1A_64_PRIME = 0x100000001B3ULL;
static constexpr uint32_t MAX_BLOCKLIST_DOMAINS = 250000U;
static constexpr uint16_t BLOCKLIST_FORMAT_VERSION = 1U;
static constexpr size_t LRU_CACHE_CAPACITY = 512U;

struct __attribute__((packed)) BlocklistHeader {
    char magic[4];            // "ADBL"
    uint16_t format_version;  // 1
    uint16_t flags;           // 0
    uint64_t timestamp;       // UTC epoch seconds
    uint32_t domain_count;    // number of uint64_t hashes
    uint32_t reserved;        // 0 (aligns payload to 8-byte boundary)
    uint8_t payload_sha256[32];
};

static_assert(sizeof(BlocklistHeader) == 56, "BlocklistHeader must be exactly 56 bytes");

inline bool validate_header_basic(const BlocklistHeader& hdr) {
    if (std::memcmp(hdr.magic, "ADBL", 4) != 0) return false;
    if (hdr.format_version != BLOCKLIST_FORMAT_VERSION) return false;
    if (hdr.domain_count > MAX_BLOCKLIST_DOMAINS) return false;
    return true;
}

inline uint64_t fnv1a_64_lower(std::string_view domain) {
    uint64_t h = FNV1A_64_OFFSET_BASIS;
    for (char c : domain) {
        uint8_t b = static_cast<uint8_t>(std::tolower(static_cast<unsigned char>(c)));
        h ^= b;
        h *= FNV1A_64_PRIME;
    }
    return h;
}

inline bool binary_search_hash(const uint64_t* sorted_hashes, uint32_t count, uint64_t target) {
    if (!sorted_hashes || count == 0) return false;
    uint32_t lo = 0;
    uint32_t hi = count;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        uint64_t v = sorted_hashes[mid];
        if (v == target) return true;
        if (v < target) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return false;
}

// Walks domain and all parent domains (e.g., a.b.ads.com -> b.ads.com -> ads.com)
inline bool match_domain_or_parent(const uint64_t* sorted_hashes, uint32_t count, std::string_view domain) {
    if (!sorted_hashes || count == 0 || domain.empty()) return false;
    while (!domain.empty() && domain.back() == '.') {
        domain.remove_suffix(1);
    }
    size_t pos = 0;
    while (pos < domain.size()) {
        std::string_view sub = domain.substr(pos);
        if (sub.find('.') == std::string_view::npos) {
            break;  // Do not match bare TLDs
        }
        if (binary_search_hash(sorted_hashes, count, fnv1a_64_lower(sub))) {
            return true;
        }
        size_t dot = domain.find('.', pos);
        if (dot == std::string_view::npos) break;
        pos = dot + 1;
    }
    return false;
}

// Compact internal-RAM LRU cache for the last 512 resolved domains (keyed by FNV-1a 64-bit hash)
class DnsLruCache {
public:
    struct Entry {
        uint64_t key_hash = 0;
        uint32_t last_tick = 0;
        bool blocked = false;
        bool valid = false;
    };

    void clear() {
        for (auto& e : entries_) {
            e.valid = false;
        }
        tick_ = 0;
    }

    bool get(uint64_t key_hash, bool& out_blocked) {
        for (auto& e : entries_) {
            if (e.valid && e.key_hash == key_hash) {
                e.last_tick = ++tick_;
                out_blocked = e.blocked;
                return true;
            }
        }
        return false;
    }

    void put(uint64_t key_hash, bool blocked) {
        size_t victim = 0;
        uint32_t oldest = UINT32_MAX;

        for (size_t i = 0; i < LRU_CACHE_CAPACITY; ++i) {
            if (entries_[i].valid && entries_[i].key_hash == key_hash) {
                entries_[i].blocked = blocked;
                entries_[i].last_tick = ++tick_;
                return;
            }
            if (!entries_[i].valid) {
                entries_[i].key_hash = key_hash;
                entries_[i].blocked = blocked;
                entries_[i].last_tick = ++tick_;
                entries_[i].valid = true;
                return;
            }
            if (entries_[i].last_tick < oldest) {
                oldest = entries_[i].last_tick;
                victim = i;
            }
        }

        entries_[victim].key_hash = key_hash;
        entries_[victim].blocked = blocked;
        entries_[victim].last_tick = ++tick_;
        entries_[victim].valid = true;
    }

private:
    Entry entries_[LRU_CACHE_CAPACITY];
    uint32_t tick_ = 0;
};

}  // namespace adblock

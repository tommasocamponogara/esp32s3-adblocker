#pragma once

#include <atomic>
#include <cstdint>
#include <string>

#include "blocklist_engine.h"
#include "config_store.h"

class DnsServer {
public:
    DnsServer(BlocklistEngine& engine, const DeviceConfig& cfg);
    bool start();

    // Used by background OTA updater to detect idle windows before rebooting
    uint32_t seconds_since_last_query() const;

private:
    static void task_entry(void* arg);
    void run_loop();

    bool parse_qname(const uint8_t* pkt, size_t len, size_t offset,
                     std::string& out_domain, size_t& out_next_offset,
                     uint16_t& out_qtype, uint16_t& out_qclass);
    size_t build_blocked_response(const uint8_t* req, size_t req_len,
                                  uint16_t qtype, uint8_t* resp, size_t resp_cap);
    int forward_to_upstream(const uint8_t* req, size_t req_len,
                            uint8_t* resp, size_t resp_cap,
                            const std::string& upstream_ip);

    BlocklistEngine& engine_;
    std::string primary_dns_;
    std::string secondary_dns_;
    std::atomic<int64_t> last_query_us_{0};
};

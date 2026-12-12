#include "dns_server.h"

#include <arpa/inet.h>
#include <cctype>
#include <cstring>
#include <sys/socket.h>
#include <unistd.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char* TAG = "dns_server";
static constexpr size_t DNS_MAX_PKT = 512;

DnsServer::DnsServer(BlocklistEngine& engine, const DeviceConfig& cfg)
    : engine_(engine),
      primary_dns_(cfg.dns_primary),
      secondary_dns_(cfg.dns_secondary) {
    last_query_us_.store(esp_timer_get_time(), std::memory_order_relaxed);
}

bool DnsServer::start() {
    // Pin DNS UDP server to Core 1 at high priority so background HTTPS/OTA on Core 0 never adds latency
    BaseType_t ok = xTaskCreatePinnedToCore(
        &DnsServer::task_entry, "dns_srv", 6144, this, tskIDLE_PRIORITY + 6, nullptr, 1);
    return ok == pdPASS;
}

uint32_t DnsServer::seconds_since_last_query() const {
    int64_t diff = esp_timer_get_time() - last_query_us_.load(std::memory_order_relaxed);
    if (diff <= 0) return 0;
    return static_cast<uint32_t>(diff / 1000000LL);
}

void DnsServer::task_entry(void* arg) {
    static_cast<DnsServer*>(arg)->run_loop();
}

bool DnsServer::parse_qname(const uint8_t* pkt, size_t len, size_t offset,
                            std::string& out_domain, size_t& out_next_offset,
                            uint16_t& out_qtype, uint16_t& out_qclass) {
    if (len < 12 || offset >= len) return false;
    out_domain.clear();
    out_domain.reserve(64);

    size_t pos = offset;
    size_t jumped_next = 0;
    int jumps = 0;

    while (pos < len) {
        uint8_t label_len = pkt[pos];
        if (label_len == 0) {
            pos++;
            break;
        }
        if ((label_len & 0xC0) == 0xC0) {
            if (pos + 1 >= len || ++jumps > 8) return false;
            if (jumped_next == 0) jumped_next = pos + 2;
            pos = ((label_len & 0x3F) << 8) | pkt[pos + 1];
            continue;
        }
        if (label_len > 63 || pos + 1 + label_len > len) return false;
        if (!out_domain.empty()) out_domain.push_back('.');
        for (size_t i = 0; i < label_len; ++i) {
            out_domain.push_back(static_cast<char>(
                std::tolower(static_cast<unsigned char>(pkt[pos + 1 + i]))));
        }
        pos += 1 + label_len;
        if (out_domain.size() > 253) return false;
    }

    size_t after_qname = (jumped_next != 0) ? jumped_next : pos;
    if (after_qname + 4 > len) return false;

    out_qtype = (static_cast<uint16_t>(pkt[after_qname]) << 8) | pkt[after_qname + 1];
    out_qclass = (static_cast<uint16_t>(pkt[after_qname + 2]) << 8) | pkt[after_qname + 3];
    out_next_offset = after_qname + 4;
    return !out_domain.empty();
}

size_t DnsServer::build_blocked_response(const uint8_t* req, size_t req_len,
                                         uint16_t qtype, uint8_t* resp, size_t resp_cap) {
    if (req_len < 12 || req_len + 32 > resp_cap) return 0;

    // Copy header + question section
    std::memcpy(resp, req, req_len);

    // Flags: QR=1 (response), AA=1, RD copied, RA=1, RCODE=0 (NOERROR)
    resp[2] = static_cast<uint8_t>(0x84 | (req[2] & 0x01));
    resp[3] = 0x80;
    // ANCOUNT = 1 for A (1) or AAAA (28), else 0 (NODATA)
    bool has_answer = (qtype == 1 || qtype == 28);
    resp[6] = 0x00;
    resp[7] = has_answer ? 0x01 : 0x00;
    // NSCOUNT = 0, ARCOUNT = 0
    resp[8] = 0x00;
    resp[9] = 0x00;
    resp[10] = 0x00;
    resp[11] = 0x00;

    // Trim any EDNS0 additional section after the first question
    std::string dummy;
    size_t q_end = 12;
    uint16_t qt = 0, qc = 0;
    if (!parse_qname(req, req_len, 12, dummy, q_end, qt, qc)) {
        return 0;
    }

    size_t out_len = q_end;
    if (!has_answer) {
        return out_len;
    }

    // Answer RR: pointer to QNAME at offset 12 (0xC00C)
    resp[out_len++] = 0xC0;
    resp[out_len++] = 0x0C;
    // TYPE
    resp[out_len++] = static_cast<uint8_t>((qtype >> 8) & 0xFF);
    resp[out_len++] = static_cast<uint8_t>(qtype & 0xFF);
    // CLASS = IN (1)
    resp[out_len++] = 0x00;
    resp[out_len++] = 0x01;
    // TTL = 60 seconds (fast effect when user pauses or whitelists)
    resp[out_len++] = 0x00;
    resp[out_len++] = 0x00;
    resp[out_len++] = 0x00;
    resp[out_len++] = 0x3C;

    if (qtype == 1) {
        // RDLENGTH = 4, RDATA = 0.0.0.0
        resp[out_len++] = 0x00;
        resp[out_len++] = 0x04;
        resp[out_len++] = 0x00;
        resp[out_len++] = 0x00;
        resp[out_len++] = 0x00;
        resp[out_len++] = 0x00;
    } else {
        // AAAA: RDLENGTH = 16, RDATA = ::
        resp[out_len++] = 0x00;
        resp[out_len++] = 0x10;
        std::memset(resp + out_len, 0, 16);
        out_len += 16;
    }
    return out_len;
}

int DnsServer::forward_to_upstream(const uint8_t* req, size_t req_len,
                                   uint8_t* resp, size_t resp_cap,
                                   const std::string& upstream_ip) {
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) return -1;

    struct timeval tv{};
    tv.tv_sec = 1;
    tv.tv_usec = 500000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(53);
    inet_pton(AF_INET, upstream_ip.c_str(), &dst.sin_addr);

    int sent = sendto(sock, req, req_len, 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
    int got = -1;
    if (sent > 0) {
        got = recvfrom(sock, resp, resp_cap, 0, nullptr, nullptr);
    }
    close(sock);
    return got;
}

void DnsServer::run_loop() {
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        ESP_LOGE(TAG, "Failed to create UDP:53 socket");
        vTaskDelete(nullptr);
        return;
    }

    int reuse = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ESP_LOGE(TAG, "Failed to bind UDP port 53");
        close(sock);
        vTaskDelete(nullptr);
        return;
    }

    ESP_LOGI(TAG, "DNS AdBlocker listening on 0.0.0.0:53 (upstream=%s, fallback=%s)",
             primary_dns_.c_str(), secondary_dns_.c_str());

    uint8_t req[DNS_MAX_PKT];
    uint8_t resp[DNS_MAX_PKT];
    std::string domain;

    while (true) {
        sockaddr_in client{};
        socklen_t client_len = sizeof(client);
        int n = recvfrom(sock, req, sizeof(req), 0, reinterpret_cast<sockaddr*>(&client), &client_len);
        if (n < 12) continue;

        last_query_us_.store(esp_timer_get_time(), std::memory_order_relaxed);

        size_t next_off = 0;
        uint16_t qtype = 0, qclass = 0;
        bool parsed = parse_qname(req, static_cast<size_t>(n), 12, domain, next_off, qtype, qclass);

        if (parsed && engine_.should_block(domain)) {
            size_t rlen = build_blocked_response(req, static_cast<size_t>(n), qtype, resp, sizeof(resp));
            if (rlen > 0) {
                sendto(sock, resp, rlen, 0, reinterpret_cast<sockaddr*>(&client), client_len);
            }
            continue;
        }

        int rlen = forward_to_upstream(req, static_cast<size_t>(n), resp, sizeof(resp), primary_dns_);
        if (rlen <= 0 && !secondary_dns_.empty()) {
            rlen = forward_to_upstream(req, static_cast<size_t>(n), resp, sizeof(resp), secondary_dns_);
        }
        if (rlen > 0) {
            sendto(sock, resp, static_cast<size_t>(rlen), 0, reinterpret_cast<sockaddr*>(&client), client_len);
        }
    }
}

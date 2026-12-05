#include "client/client.h"
#include "common/log.h"
#include "common/util.h"

#include <atomic>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <thread>
#include <vector>

static std::atomic<bool> g_stop{false};
static std::atomic<bool> g_echo_ok{false};
static hvpn::ClientEngine* g_engine = nullptr;

static void on_signal(int) {
    g_stop = true;
}

static std::vector<uint8_t> make_udp_packet(uint32_t src, uint32_t dst, const std::string& payload) {
    std::vector<uint8_t> p(20 + payload.size(), 0);
    p[0] = 0x45;
    p[2] = static_cast<uint8_t>((p.size() >> 8) & 0xff);
    p[3] = static_cast<uint8_t>(p.size() & 0xff);
    p[8] = 64;
    p[9] = 17;
    for (int i = 0; i < 4; ++i) {
        p[12 + i] = static_cast<uint8_t>(src >> (24 - i * 8));
        p[16 + i] = static_cast<uint8_t>(dst >> (24 - i * 8));
    }
    std::memcpy(p.data() + 20, payload.data(), payload.size());
    return p;
}

int main(int argc, char** argv) {
    hvpn::ClientConfig cfg;
    bool echo = false;
    bool send_test = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto next = [&](std::string& out) {
            if (i + 1 < argc) out = argv[++i];
        };
        if (a == "--server") next(cfg.server);
        else if (a == "--port") {
            std::string v;
            next(v);
            cfg.port = static_cast<uint16_t>(std::atoi(v.c_str()));
        } else if (a == "--network") next(cfg.network);
        else if (a == "--login") next(cfg.login);
        else if (a == "--password") next(cfg.password);
        else if (a == "--ca") next(cfg.ca_file);
        else if (a == "--pin") next(cfg.pin_sha256);
        else if (a == "--up") {
            std::string v;
            next(v);
            cfg.up_kbps = static_cast<uint32_t>(std::atoi(v.c_str()));
        } else if (a == "--down") {
            std::string v;
            next(v);
            cfg.down_kbps = static_cast<uint32_t>(std::atoi(v.c_str()));
        } else if (a == "--no-tun") cfg.no_tun = true;
        else if (a == "--insecure") cfg.insecure = true;
        else if (a == "--echo") echo = true;
        else if (a == "--send-test") send_test = true;
        else if (a == "--help" || a == "-h") {
            std::cout << "hvpn-client --server HOST --network NET --login USER [--port 443] [--password PW] "
                         "[--up 10000] [--down 10000] [--ca FILE] [--pin HEX] [--insecure] [--no-tun]\n";
            return 0;
        }
    }
    if (cfg.server.empty() || cfg.network.empty() || cfg.login.empty()) {
        std::cerr << "server, network and login are required\n";
        return 1;
    }
    if (cfg.password.empty()) {
        const char* p = std::getenv("HVPN_PASSWORD");
        if (p) cfg.password = p;
    }
    if (cfg.password.empty()) {
        std::cerr << "password: ";
        std::getline(std::cin, cfg.password);
    }
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    hvpn::crypto_init();
    hvpn::ClientEngine engine;
    g_engine = &engine;
    cfg.packet_sink = [&](const std::vector<uint8_t>& p) {
        if (p.size() < 29) return;
        std::string payload(reinterpret_cast<const char*>(p.data() + 20), p.size() - 20);
        if (echo) {
            std::vector<uint8_t> reply = p;
            for (int i = 0; i < 4; ++i) {
                reply[12 + i] = p[16 + i];
                reply[16 + i] = p[12 + i];
            }
            std::memcpy(reply.data() + 20, "hvpn-pong", 9);
            g_engine->send_raw_ip(reply.data(), reply.size());
            std::cout << "ECHO_SENT" << std::endl;
        }
        if (send_test && payload == "hvpn-pong") {
            g_echo_ok = true;
            std::cout << "ECHO_OK" << std::endl;
        }
    };
    engine.start(cfg);
    int ticks = 0;
    bool sent_test = false;
    while (!g_stop) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        auto s = engine.snapshot();
        if (send_test && !sent_test && s.connected && !s.peers.empty()) {
            auto pkt = make_udp_packet(s.ip, s.peers.front().ip, "hvpn-ping");
            if (engine.send_raw_ip(pkt.data(), pkt.size())) {
                sent_test = true;
                std::cout << "ECHO_SENT" << std::endl;
            }
        }
        if (++ticks % 10 == 0) {
            std::cout << (s.connected ? "online" : "offline") << " ip=" << hvpn::u32_to_ip(s.ip)
                      << " relay=" << s.rtt_ms << "ms rx=" << hvpn::format_bytes(s.rx)
                      << " tx=" << hvpn::format_bytes(s.tx) << " peers=" << s.peers.size();
            if (!s.error.empty()) std::cout << " error=" << s.error;
            std::cout << std::endl;
        }
    }
    engine.stop();
    return 0;
}

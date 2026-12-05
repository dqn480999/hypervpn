#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "common/crypto.h"
#include "common/endpoint.h"
#include "common/protocol.h"
#include "common/tun.h"

namespace hvpn {

struct ClientConfig {
    std::string server = kServerHost;
    uint16_t port = kServerPort;
    std::string network = kDefaultNetwork;
    std::string login;
    std::string password;
    std::string ca_file;
    std::string pin_sha256;
    bool insecure = false;
    uint32_t up_kbps = 10000;
    uint32_t down_kbps = 10000;
    uint32_t mtu = kMtu;
    bool no_tun = false;
    bool drop_privileges = true;
    std::string identity_path;
    std::string known_peers_path;
    std::function<void(const std::vector<uint8_t>&)> packet_sink;
    std::function<void(const std::string&)> event_sink;
};

struct PeerView {
    uint32_t ip = 0;
    std::string login;
    std::string fingerprint;
    uint64_t rx = 0;
    uint64_t tx = 0;
    int rtt_ms = -1;
    bool trusted = true;
};

struct ClientSnapshot {
    bool running = false;
    bool connected = false;
    bool tun_up = false;
    std::string status = "idle";
    std::string error;
    std::string server;
    std::string network;
    std::string login;
    uint16_t port = 0;
    uint32_t ip = 0;
    uint32_t mask = 0;
    uint32_t mtu = 0;
    uint64_t rx = 0;
    uint64_t tx = 0;
    uint32_t up_kbps = 0;
    uint32_t down_kbps = 0;
    int rtt_ms = -1;
    std::vector<PeerView> peers;
};

class ClientEngine {
public:
    ClientEngine();
    ~ClientEngine();
    ClientEngine(const ClientEngine&) = delete;
    ClientEngine& operator=(const ClientEngine&) = delete;

    bool start(const ClientConfig& cfg);
    void stop();
    ClientSnapshot snapshot() const;
    void set_limits(uint32_t up_kbps, uint32_t down_kbps);
    bool send_raw_ip(const uint8_t* data, size_t len);

private:
    struct Conn;
    struct PeerState;

    void run();
    std::shared_ptr<Conn> connect_and_auth(std::string& err);
    void net_loop(const std::shared_ptr<Conn>& c);
    void handle_frame(const std::shared_ptr<Conn>& c, const Frame& f);
    void tun_loop();
    void ensure_tun(const std::shared_ptr<Conn>& c);
    void drop_privileges();
    void set_status(const std::string& s);
    void set_error(const std::string& s);
    void load_identity();
    void load_known();
    void save_known();
    bool peer_trusted(const PeerInfo& p, bool& changed, std::string& fingerprint);
    bool send_to_peer_locked(Conn& c, uint32_t dst, const uint8_t* packet, size_t len);
    bool derive_out(Conn& c, uint32_t dst, PeerState& peer);
    bool derive_in(Conn& c, const KeyOfferMsg& offer, const PeerState& peer);
    void send_server_ping(Conn& c);
    void send_peer_pings(Conn& c);

    ClientConfig cfg_;
    PeerInfo self_;
    mutable std::mutex state_mu_;
    ClientSnapshot snap_;
    std::atomic<bool> stop_{false};
    std::atomic<bool> running_{false};
    std::atomic<uint32_t> limit_up_{10000};
    std::atomic<uint32_t> limit_down_{10000};
    std::thread run_thread_;
    std::thread tun_thread_;
    std::shared_ptr<Conn> conn_;
    mutable std::mutex conn_mu_;
    std::unique_ptr<ITun> tun_;
    mutable std::mutex tun_mu_;
    uint32_t tun_ip_ = 0;
    bool tun_thread_started_ = false;
    bool privileges_dropped_ = false;
    Identity identity_;
    std::map<std::string, std::vector<uint8_t>> known_;
    mutable std::mutex known_mu_;
    std::string known_path_;
    static constexpr const char* kE2eLabel = "hvpn-e2e-v2";
};

}

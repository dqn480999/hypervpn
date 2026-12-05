#include "client/client.h"

#include "common/crypto.h"
#include "common/log.h"
#include "common/net.h"
#include "common/ratelimit.h"
#include "common/util.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <thread>

#ifndef HVPN_WINDOWS
#include <pwd.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace hvpn {

struct OutKey {
    std::vector<uint8_t> key;
    std::vector<uint8_t> prefix;
    uint64_t counter = 0;
    bool ready = false;
};

struct InKey {
    std::vector<uint8_t> key;
    std::vector<uint8_t> prefix;
    ReplayWindow replay;
};

struct ClientEngine::PeerState {
    PeerInfo info;
    bool trusted = false;
    int rtt = -1;
    uint64_t rx = 0;
    uint64_t tx = 0;
};

struct ClientEngine::Conn {
    std::shared_ptr<TlsConnection> tls;
    std::mutex mu;
    std::map<uint32_t, PeerState> peers;
    std::map<uint32_t, OutKey> out;
    std::map<uint32_t, InKey> in;
    XKey x;
    KemKey kem;
    Identity id;
    uint32_t my_ip = 0;
    uint32_t mask = 0;
    uint32_t mtu = kMtu;
    uint32_t up_kbps = 0;
    uint32_t down_kbps = 0;
    std::atomic<bool> alive{true};
    TokenBucket up;
    TokenBucket down;
    uint64_t rx = 0;
    uint64_t tx = 0;
    int rtt = -1;
    uint64_t server_ping_ts = 0;
};

static bool recv_frame(TlsConnection& conn, FrameDecoder& dec, Frame& f, int timeout_ms) {
    uint8_t buf[8192];
    uint64_t deadline = mono_ms() + static_cast<uint64_t>(timeout_ms);
    while (mono_ms() < deadline) {
        if (dec.next(f)) return true;
        int n = conn.read_some(buf, sizeof(buf), 500);
        if (n > 0) dec.feed(buf, static_cast<size_t>(n));
        else if (n < 0) return false;
    }
    return dec.next(f);
}

static double kbps_to_bps(uint32_t kbps) {
    return static_cast<double>(kbps) * 125.0;
}

static std::string friendly_connect_error(const std::string& raw) {
    std::string e = lower(raw);
    if (e.find("certificate") != std::string::npos) return "relay certificate verification failed";
    if (e.find("unexpected eof") != std::string::npos || e.find("closed") != std::string::npos ||
        e.find("reset") != std::string::npos) return "relay closed the connection";
    if (e.find("refused") != std::string::npos || e.find("timeout") != std::string::npos ||
        e.find("timed out") != std::string::npos || e.find("in progress") != std::string::npos ||
        e.find("unreachable") != std::string::npos) return "relay is unreachable";
    return "relay is unreachable";
}

static std::string derive_login(const Identity& id) {
    std::vector<uint8_t> h;
    hash_parts(h, {std::span<const uint8_t>(id.pk.data(), id.pk.size())});
    return "u" + hex_encode(h.data(), 4);
}

static std::string fingerprint_of(const std::vector<uint8_t>& pk) {
    std::string h = hex_encode(pk.data(), pk.size());
    std::string out;
    for (size_t i = 0; i < h.size() && i < 16; i += 2) {
        if (!out.empty()) out.push_back(':');
        out += h.substr(i, 2);
    }
    return out;
}

ClientEngine::ClientEngine() = default;

ClientEngine::~ClientEngine() {
    stop();
    std::lock_guard<std::mutex> g(tun_mu_);
    if (tun_) {
        tun_->close();
        tun_.reset();
    }
}

bool ClientEngine::start(const ClientConfig& cfg) {
    if (running_) return false;
    if (run_thread_.joinable()) run_thread_.join();
    if (tun_thread_.joinable()) tun_thread_.join();
    if (cfg.server.empty() || cfg.network.empty()) return false;
    cfg_ = cfg;
    limit_up_ = cfg.up_kbps;
    limit_down_ = cfg.down_kbps;
    stop_ = false;
    running_ = true;
    known_path_ = cfg_.known_peers_path.empty()
                      ? (config_dir() / "known_peers").string()
                      : cfg_.known_peers_path;
    load_identity();
    if (cfg_.login.empty()) cfg_.login = derive_login(identity_);
    {
        std::lock_guard<std::mutex> g(state_mu_);
        snap_ = ClientSnapshot{};
        snap_.running = true;
        snap_.server = cfg_.server;
        snap_.port = cfg_.port;
        snap_.network = cfg_.network;
        snap_.login = cfg_.login;
        snap_.up_kbps = cfg_.up_kbps;
        snap_.down_kbps = cfg_.down_kbps;
        snap_.status = "connecting";
    }
    load_known();
    run_thread_ = std::thread([this] { run(); });
    return true;
}

void ClientEngine::stop() {
    stop_ = true;
    if (run_thread_.joinable()) run_thread_.join();
    if (tun_thread_.joinable()) tun_thread_.join();
    {
        std::lock_guard<std::mutex> g(conn_mu_);
        conn_.reset();
    }
    if (!privileges_dropped_) {
        std::lock_guard<std::mutex> g(tun_mu_);
        if (tun_) {
            tun_->close();
            tun_.reset();
        }
        tun_ip_ = 0;
    }
    tun_thread_started_ = false;
    running_ = false;
    std::lock_guard<std::mutex> g(state_mu_);
    snap_.running = false;
    snap_.connected = false;
    snap_.tun_up = false;
    snap_.status = "stopped";
}

void ClientEngine::set_status(const std::string& s) {
    std::string ev;
    {
        std::lock_guard<std::mutex> g(state_mu_);
        snap_.status = s;
        ev = s;
    }
    if (cfg_.event_sink) cfg_.event_sink(ev);
}

void ClientEngine::set_error(const std::string& s) {
    {
        std::lock_guard<std::mutex> g(state_mu_);
        snap_.error = s;
    }
    log_warn(s);
}

void ClientEngine::load_identity() {
    std::string path = cfg_.identity_path.empty()
                           ? (config_dir() / "identity.key").string()
                           : cfg_.identity_path;
    cfg_.identity_path = path;
    ensure_dir(std::filesystem::path(path).parent_path());
    if (std::filesystem::exists(path) && identity_load(path, identity_)) {
        return;
    }
    identity_ = identity_generate();
    if (!identity_save(path, identity_)) {
        set_error("cannot save identity to " + path);
    }
}

void ClientEngine::load_known() {
    std::string data = read_file(known_path_);
    std::lock_guard<std::mutex> g(known_mu_);
    for (const auto& line : split(data, '\n')) {
        std::string t = trim(line);
        if (t.empty()) continue;
        auto p = split(t, '\t');
        if (p.size() < 3) continue;
        known_[p[0] + "/" + p[1]] = hex_decode(p[2]);
    }
}

void ClientEngine::save_known() {
    std::string out;
    {
        std::lock_guard<std::mutex> g(known_mu_);
        for (const auto& [key, pk] : known_) {
            auto p = key.find('/');
            if (p == std::string::npos) continue;
            out += key.substr(0, p) + "\t" + key.substr(p + 1) + "\t" + hex_encode(pk.data(), pk.size()) + "\n";
        }
    }
    ensure_dir(std::filesystem::path(known_path_).parent_path());
    write_file(known_path_, out, 0600);
}

bool ClientEngine::peer_trusted(const PeerInfo& p, bool& changed, std::string& fingerprint) {
    changed = false;
    fingerprint = fingerprint_of(p.ed_pk);
    if (p.ed_pk.size() != 32 || p.x_pk.size() != 32 || p.sig.size() != 64) return false;
    auto data = peer_sign_data(cfg_.network, p.login, p.x_pk, p.kem_pk);
    if (!ed_verify(p.ed_pk, data, p.sig)) return false;
    std::string key = cfg_.network + "/" + p.login;
    bool added = false;
    bool ok = true;
    {
        std::lock_guard<std::mutex> g(known_mu_);
        auto it = known_.find(key);
        if (it == known_.end()) {
            known_[key] = p.ed_pk;
            added = true;
        } else if (it->second != p.ed_pk) {
            changed = true;
            ok = false;
        }
    }
    if (added) save_known();
    return ok;
}

std::shared_ptr<ClientEngine::Conn> ClientEngine::connect_and_auth(std::string& err) {
    TlsClientOptions topt;
    topt.ca_file = cfg_.ca_file;
    topt.insecure = cfg_.insecure;
    topt.pin_sha256 = cfg_.pin_sha256;
    TlsConnection* raw = nullptr;
    std::string last_error;
    raw = TlsConnection::connect(cfg_.server, cfg_.port, topt, last_error, cfg_.server);
    if (!raw) {
        std::string lan;
        if (udp_discover_lan(cfg_.port, lan, 350) && !lan.empty() && lan != cfg_.server) {
            std::string local_error;
            raw = TlsConnection::connect(lan, cfg_.port, topt, local_error, cfg_.server);
            if (!raw) last_error = local_error;
        }
    }
    if (!raw) {
        err = friendly_connect_error(last_error);
        return nullptr;
    }
    std::shared_ptr<TlsConnection> tls(raw);
    FrameDecoder dec;
    Frame f;

    ClientHelloMsg hello;
    hello.network = cfg_.network;
    hello.login = cfg_.login;
    hello.client_nonce = random_bytes(32);
    if (!send_frame(*tls, static_cast<uint8_t>(Msg::ClientHello), serialize(hello))) {
        err = "send hello failed";
        tls->close();
        return nullptr;
    }
    if (!recv_frame(*tls, dec, f, 10000) || f.type != static_cast<uint8_t>(Msg::ServerHello)) {
        err = "no server hello";
        tls->close();
        return nullptr;
    }
    ServerHelloMsg sh;
    if (!parse(f.body, sh) || sh.version != kVersion || sh.server_nonce.size() != 32) {
        err = "bad server hello";
        tls->close();
        return nullptr;
    }

    auto c = std::make_shared<Conn>();
    c->tls = tls;
    c->id = identity_;
    c->x = x_generate();
    if (kem_available()) c->kem = kem_generate();

    auto auth_data = auth_sign_data(cfg_.network, cfg_.login, sh.server_nonce, hello.client_nonce,
                                    c->id.pk, c->x.pk, c->kem.pub);
    auto peer_data = peer_sign_data(cfg_.network, cfg_.login, c->x.pk, c->kem.pub);
    AuthRequestMsg ar;
    ar.password = cfg_.password;
    ar.ed_pk = c->id.pk;
    ar.x_pk = c->x.pk;
    ar.kem_pk = c->kem.pub;
    if (!ed_sign(c->id, auth_data, ar.sig) || !ed_sign(c->id, peer_data, ar.peer_sig)) {
        err = "signing failed";
        tls->close();
        return nullptr;
    }
    if (!send_frame(*tls, static_cast<uint8_t>(Msg::AuthRequest), serialize(ar))) {
        err = "send auth failed";
        tls->close();
        return nullptr;
    }
    if (!recv_frame(*tls, dec, f, 15000)) {
        err = "auth timeout";
        tls->close();
        return nullptr;
    }
    if (f.type == static_cast<uint8_t>(Msg::AuthFail)) {
        AuthFailMsg af;
        parse(f.body, af);
        err = af.message.empty() ? "authentication failed" : af.message;
        tls->close();
        return nullptr;
    }
    if (f.type != static_cast<uint8_t>(Msg::AuthOk)) {
        err = "unexpected auth reply";
        tls->close();
        return nullptr;
    }
    AuthOkMsg ok;
    if (!parse(f.body, ok)) {
        err = "bad auth reply";
        tls->close();
        return nullptr;
    }
    c->my_ip = ok.ip;
    c->mask = ok.mask;
    c->mtu = ok.mtu ? ok.mtu : kMtu;
    c->up_kbps = limit_up_.load();
    c->down_kbps = limit_down_.load();
    c->up.set_rate(kbps_to_bps(c->up_kbps));
    c->down.set_rate(kbps_to_bps(c->down_kbps));
    self_.ip = ok.ip;
    self_.login = cfg_.login;
    self_.ed_pk = c->id.pk;
    self_.x_pk = c->x.pk;
    self_.kem_pk = c->kem.pub;
    self_.sig = ar.peer_sig;

    {
        std::lock_guard<std::mutex> g(c->mu);
        for (const auto& p : ok.peers) {
            bool changed = false;
            std::string fp;
            bool trusted = peer_trusted(p, changed, fp);
            PeerState st;
            st.info = p;
            st.trusted = trusted;
            c->peers[p.ip] = st;
            if (!trusted) {
                log_warn("peer " + p.login + " identity " + (changed ? "changed" : "invalid") + " (" + fp + ")");
            }
        }
    }
    {
        std::lock_guard<std::mutex> g(state_mu_);
        snap_.ip = c->my_ip;
        snap_.mask = c->mask;
        snap_.mtu = c->mtu;
        snap_.connected = true;
        snap_.error.clear();
        snap_.status = "online";
    }
    return c;
}

void ClientEngine::net_loop(const std::shared_ptr<Conn>& c) {
    FrameDecoder dec;
    uint8_t buf[8192];
    uint64_t last_server_ping = 0;
    uint64_t last_peer_ping = 0;
    while (!stop_ && c->alive) {
        int n = c->tls ? c->tls->read_some(buf, sizeof(buf), 500) : -1;
        if (n > 0) {
            dec.feed(buf, static_cast<size_t>(n));
        } else if (n < 0) {
            if (!stop_) set_error("connection closed by relay");
            break;
        }
        Frame f;
        while (dec.next(f)) handle_frame(c, f);
        uint64_t now = mono_ms();
        {
            std::lock_guard<std::mutex> g(c->mu);
            if (now - last_server_ping > 3000) {
                send_server_ping(*c);
                last_server_ping = now;
            }
            if (now - last_peer_ping > 5000) {
                send_peer_pings(*c);
                last_peer_ping = now;
            }
        }
    }
}

void ClientEngine::handle_frame(const std::shared_ptr<Conn>& c, const Frame& f) {
    if (f.type == static_cast<uint8_t>(Msg::Data)) {
        DataFrameMsg d;
        if (!parse(f.body, d)) return;
        std::vector<uint8_t> plain;
        bool ok = false;
        {
            std::lock_guard<std::mutex> g(c->mu);
            if (d.dst_ip != c->my_ip) return;
            auto pit = c->peers.find(d.src_ip);
            auto kit = c->in.find(d.src_ip);
            if (pit == c->peers.end() || kit == c->in.end() || d.nonce.size() != 24) return;
            if (!pit->second.trusted) return;
            InKey& k = kit->second;
            uint64_t counter = 0;
            for (int i = 0; i < 8; ++i) counter = (counter << 8) | d.nonce[8 + i];
            std::vector<uint8_t> prefix(d.nonce.begin(), d.nonce.begin() + 8);
            if (prefix != k.prefix) return;
            if (!k.replay.accept(counter)) return;
            auto aad = make_aad(d.src_ip, d.dst_ip, prefix, counter);
            if (!c->down.allow(d.cipher.size(), mono_ms())) return;
            if (!aead_decrypt(k.key, d.nonce, aad, d.cipher, plain)) return;
            pit->second.rx += plain.size();
            c->rx += plain.size();
            ok = true;
        }
        if (ok && !plain.empty()) {
            if (cfg_.no_tun || !tun_) {
                if (cfg_.packet_sink) cfg_.packet_sink(plain);
            } else {
                std::lock_guard<std::mutex> g(tun_mu_);
                if (tun_) tun_->write(plain.data(), plain.size());
            }
        }
        return;
    }
    if (f.type == static_cast<uint8_t>(Msg::KeyOffer)) {
        KeyOfferMsg k;
        if (!parse(f.body, k)) return;
        std::lock_guard<std::mutex> g(c->mu);
        auto pit = c->peers.find(k.src_ip);
        if (pit == c->peers.end() || !pit->second.trusted) return;
        if (!derive_in(*c, k, pit->second)) return;
        return;
    }
    if (f.type == static_cast<uint8_t>(Msg::PeerJoined) || f.type == static_cast<uint8_t>(Msg::PeerList)) {
        PeerListMsg pl;
        if (!parse(f.body, pl)) return;
        std::lock_guard<std::mutex> g(c->mu);
        if (f.type == static_cast<uint8_t>(Msg::PeerList)) {
            c->peers.clear();
            c->out.clear();
            c->in.clear();
        }
        for (const auto& p : pl.peers) {
            if (p.ip == c->my_ip) continue;
            bool changed = false;
            std::string fp;
            bool trusted = peer_trusted(p, changed, fp);
            PeerState st;
            st.info = p;
            st.trusted = trusted;
            auto old = c->peers.find(p.ip);
            if (old != c->peers.end()) {
                st.rx = old->second.rx;
                st.tx = old->second.tx;
                c->out.erase(p.ip);
                c->in.erase(p.ip);
            }
            c->peers[p.ip] = st;
            if (!trusted) log_warn("peer " + p.login + " identity " + (changed ? "changed" : "invalid"));
        }
        return;
    }
    if (f.type == static_cast<uint8_t>(Msg::PeerLeft)) {
        PeerLeftMsg pl;
        if (!parse(f.body, pl)) return;
        std::lock_guard<std::mutex> g(c->mu);
        c->peers.erase(pl.ip);
        c->out.erase(pl.ip);
        c->in.erase(pl.ip);
        return;
    }
    if (f.type == static_cast<uint8_t>(Msg::Ping)) {
        std::lock_guard<std::mutex> g(c->mu);
        send_frame(*c->tls, static_cast<uint8_t>(Msg::Pong), f.body);
        return;
    }
    if (f.type == static_cast<uint8_t>(Msg::Pong)) {
        try {
            Reader r(f.body);
            uint64_t ts = r.u64();
            std::lock_guard<std::mutex> g(c->mu);
            c->rtt = static_cast<int>(now_ms() - ts);
        } catch (const BytesError&) {
        }
        return;
    }
    if (f.type == static_cast<uint8_t>(Msg::PeerPing)) {
        try {
            Reader r(f.body);
            uint32_t src = r.u32();
            uint32_t dst = r.u32();
            uint64_t ts = r.u64();
            (void)dst;
            Writer w;
            w.u32(self_.ip);
            w.u32(src);
            w.u64(ts);
            std::lock_guard<std::mutex> g(c->mu);
            send_frame(*c->tls, static_cast<uint8_t>(Msg::PeerPong), w.data());
        } catch (const BytesError&) {
        }
        return;
    }
    if (f.type == static_cast<uint8_t>(Msg::PeerPong)) {
        try {
            Reader r(f.body);
            uint32_t src = r.u32();
            r.u32();
            uint64_t ts = r.u64();
            std::lock_guard<std::mutex> g(c->mu);
            auto it = c->peers.find(src);
            if (it != c->peers.end()) it->second.rtt = static_cast<int>(now_ms() - ts);
        } catch (const BytesError&) {
        }
        return;
    }
    if (f.type == static_cast<uint8_t>(Msg::LimitsOk)) {
        SetLimitsMsg m;
        if (!parse(f.body, m)) return;
        std::lock_guard<std::mutex> g(c->mu);
        c->up_kbps = m.up_kbps;
        c->down_kbps = m.down_kbps;
        c->up.set_rate(kbps_to_bps(m.up_kbps));
        {
            std::lock_guard<std::mutex> gs(state_mu_);
            snap_.up_kbps = m.up_kbps;
            snap_.down_kbps = m.down_kbps;
        }
        return;
    }
    if (f.type == static_cast<uint8_t>(Msg::Kick) || f.type == static_cast<uint8_t>(Msg::Bye)) {
        NoticeMsg n;
        parse(f.body, n);
        set_error(n.message.empty() ? "disconnected by relay" : n.message);
        c->alive = false;
        return;
    }
    if (f.type == static_cast<uint8_t>(Msg::ServerNotice)) {
        NoticeMsg n;
        if (parse(f.body, n)) log_info("relay: " + n.message);
    }
}

bool ClientEngine::derive_out(Conn& c, uint32_t dst, PeerState& peer) {
    auto it = c.out.find(dst);
    if (it != c.out.end() && it->second.ready) return true;
    if (!peer.trusted || peer.info.x_pk.size() != 32) return false;
    std::vector<uint8_t> ss_x;
    if (!x_shared(ss_x, c.x.sk, peer.info.x_pk)) return false;
    std::vector<uint8_t> ss_k;
    std::vector<uint8_t> ct;
    uint8_t algo = 0;
    if (c.kem.valid() && !peer.info.kem_pk.empty()) {
        if (kem_encaps(peer.info.kem_pk, ct, ss_k)) algo = 1;
        else return false;
    }
    Writer mat;
    mat.str(kE2eLabel);
    mat.str(cfg_.network);
    mat.str(cfg_.login);
    mat.str(peer.info.login);
    mat.bytes(ss_x);
    mat.bytes(ss_k);
    mat.bytes(c.x.pk);
    mat.bytes(peer.info.x_pk);
    mat.bytes(c.id.pk);
    mat.bytes(peer.info.ed_pk);
    std::vector<uint8_t> key;
    hash_parts(key, {std::span<const uint8_t>(mat.data().data(), mat.data().size())});
    std::vector<uint8_t> prefix = random_bytes(8);
    auto sigdata = key_sign_data(c.my_ip, dst, c.x.pk, ct, algo, prefix);
    std::vector<uint8_t> sig;
    if (!ed_sign(c.id, sigdata, sig)) return false;
    KeyOfferMsg offer;
    offer.src_ip = c.my_ip;
    offer.dst_ip = dst;
    offer.x_pk = c.x.pk;
    offer.kem_ct = ct;
    offer.kem_algo = algo;
    offer.prefix = prefix;
    offer.sig = sig;
    if (!send_frame(*c.tls, static_cast<uint8_t>(Msg::KeyOffer), serialize(offer))) return false;
    OutKey ok;
    ok.key = key;
    ok.prefix = prefix;
    ok.counter = 0;
    ok.ready = true;
    c.out[dst] = std::move(ok);
    return true;
}

bool ClientEngine::derive_in(Conn& c, const KeyOfferMsg& offer, const PeerState& peer) {
    if (offer.dst_ip != c.my_ip || offer.src_ip != peer.info.ip) return false;
    if (offer.x_pk.size() != 32 || offer.prefix.size() != 8 || offer.sig.size() != 64) return false;
    if (offer.kem_algo > 1) return false;
    auto sigdata = key_sign_data(offer.src_ip, offer.dst_ip, offer.x_pk, offer.kem_ct, offer.kem_algo, offer.prefix);
    if (!ed_verify(peer.info.ed_pk, sigdata, offer.sig)) return false;
    std::vector<uint8_t> ss_x;
    if (!x_shared(ss_x, c.x.sk, offer.x_pk)) return false;
    std::vector<uint8_t> ss_k;
    if (offer.kem_algo == 1) {
        if (offer.kem_ct.empty() || !c.kem.valid()) return false;
        if (!kem_decaps(c.kem.priv, offer.kem_ct, ss_k)) return false;
    }
    Writer mat;
    mat.str(kE2eLabel);
    mat.str(cfg_.network);
    mat.str(peer.info.login);
    mat.str(cfg_.login);
    mat.bytes(ss_x);
    mat.bytes(ss_k);
    mat.bytes(offer.x_pk);
    mat.bytes(c.x.pk);
    mat.bytes(peer.info.ed_pk);
    mat.bytes(c.id.pk);
    std::vector<uint8_t> key;
    hash_parts(key, {std::span<const uint8_t>(mat.data().data(), mat.data().size())});
    InKey ik;
    ik.key = key;
    ik.prefix = offer.prefix;
    c.in[offer.src_ip] = std::move(ik);
    return true;
}

bool ClientEngine::send_to_peer_locked(Conn& c, uint32_t dst, const uint8_t* packet, size_t len) {
    auto it = c.peers.find(dst);
    if (it == c.peers.end() || !it->second.trusted) return false;
    if (!derive_out(c, dst, it->second)) return false;
    auto oit = c.out.find(dst);
    if (oit == c.out.end() || !oit->second.ready) return false;
    OutKey& ok = oit->second;
    auto nonce = make_nonce(ok.prefix, ok.counter);
    auto aad = make_aad(c.my_ip, dst, ok.prefix, ok.counter);
    std::vector<uint8_t> cipher;
    if (!aead_encrypt(ok.key, nonce, aad, std::span<const uint8_t>(packet, len), cipher)) return false;
    ok.counter++;
    DataFrameMsg d;
    d.src_ip = c.my_ip;
    d.dst_ip = dst;
    d.nonce = nonce;
    d.cipher = cipher;
    if (!send_frame(*c.tls, static_cast<uint8_t>(Msg::Data), serialize(d))) return false;
    it->second.tx += len;
    c.tx += len;
    return true;
}

bool ClientEngine::send_raw_ip(const uint8_t* data, size_t len) {
    if (len < 20 || (data[0] >> 4) != 4) return false;
    size_t ihl = static_cast<size_t>(data[0] & 0x0f) * 4;
    if (ihl < 20 || len < ihl) return false;
    uint32_t dst = (static_cast<uint32_t>(data[16]) << 24) | (static_cast<uint32_t>(data[17]) << 16) |
                   (static_cast<uint32_t>(data[18]) << 8) | static_cast<uint32_t>(data[19]);
    std::shared_ptr<Conn> c;
    {
        std::lock_guard<std::mutex> g(conn_mu_);
        c = conn_;
    }
    if (!c || !c->alive) return false;
    std::lock_guard<std::mutex> g(c->mu);
    if (!c->up.allow(len, mono_ms())) return false;
    bool broadcast = dst == 0xffffffffu || dst == (c->my_ip | ~c->mask) ||
                     (dst & 0xf0000000u) == 0xe0000000u;
    if (broadcast) {
        bool sent = false;
        for (auto& [ip, peer] : c->peers) {
            if (!peer.trusted) continue;
            if (send_to_peer_locked(*c, ip, data, len)) sent = true;
        }
        return sent;
    }
    if (dst == c->my_ip) return false;
    return send_to_peer_locked(*c, dst, data, len);
}

void ClientEngine::send_server_ping(Conn& c) {
    Writer w;
    uint64_t ts = now_ms();
    c.server_ping_ts = ts;
    w.u64(ts);
    send_frame(*c.tls, static_cast<uint8_t>(Msg::Ping), w.data());
}

void ClientEngine::send_peer_pings(Conn& c) {
    uint64_t ts = now_ms();
    for (const auto& [ip, peer] : c.peers) {
        if (!peer.trusted) continue;
        Writer w;
        w.u32(c.my_ip);
        w.u32(ip);
        w.u64(ts);
        send_frame(*c.tls, static_cast<uint8_t>(Msg::PeerPing), w.data());
    }
}

void ClientEngine::ensure_tun(const std::shared_ptr<Conn>& c) {
    if (cfg_.no_tun) return;
    if (tun_ && tun_ip_ == c->my_ip) {
        if (!tun_thread_started_) {
            tun_thread_started_ = true;
            tun_thread_ = std::thread([this] { tun_loop(); });
        }
        return;
    }
    if (tun_ && tun_ip_ != c->my_ip) {
        set_error("virtual ip changed, restart client");
        stop_ = true;
        return;
    }
    TunConfig tc;
#ifdef HVPN_WINDOWS
    tc.name = "hvpn";
#else
    tc.name = "hvpn0";
#endif
    tc.ip = c->my_ip;
    tc.mask = c->mask;
    tc.mtu = c->mtu;
    auto t = make_tun();
    std::string err;
    if (!t->open(tc, err)) {
        set_error("tun: " + err);
        stop_ = true;
        return;
    }
    {
        std::lock_guard<std::mutex> g(tun_mu_);
        tun_ = std::move(t);
        tun_ip_ = c->my_ip;
    }
    {
        std::lock_guard<std::mutex> g(state_mu_);
        snap_.tun_up = true;
    }
    if (!tun_thread_started_) {
        tun_thread_started_ = true;
        tun_thread_ = std::thread([this] { tun_loop(); });
    }
    drop_privileges();
    if (privileges_dropped_) tun_ip_ = c->my_ip;
}

void ClientEngine::tun_loop() {
    uint8_t buf[2048];
    while (!stop_) {
        int n = 0;
        {
            std::lock_guard<std::mutex> g(tun_mu_);
            if (!tun_) break;
            n = tun_->read(buf, sizeof(buf), 300);
        }
        if (n > 0) send_raw_ip(buf, static_cast<size_t>(n));
    }
}

void ClientEngine::drop_privileges() {
#ifndef HVPN_WINDOWS
    if (!cfg_.drop_privileges || privileges_dropped_ || geteuid() != 0) return;
    uid_t uid = 0;
    gid_t gid = 0;
    bool have = false;
    const char* su = std::getenv("SUDO_UID");
    const char* sg = std::getenv("SUDO_GID");
    if (su && *su) {
        uid = static_cast<uid_t>(std::strtoul(su, nullptr, 10));
        gid = sg && *sg ? static_cast<gid_t>(std::strtoul(sg, nullptr, 10)) : 0;
        have = true;
    } else {
        const char* pk = std::getenv("PKEXEC_UID");
        if (pk && *pk) {
            uid = static_cast<uid_t>(std::strtoul(pk, nullptr, 10));
            struct passwd* pw = getpwuid(uid);
            if (pw) {
                gid = pw->pw_gid;
                have = true;
            }
        }
    }
    if (have && uid != 0) {
        if (setgid(gid) == 0 && setuid(uid) == 0) {
            privileges_dropped_ = true;
            log_info("privileges dropped to uid " + std::to_string(uid));
        } else {
            log_warn("could not drop privileges");
        }
    }
#endif
}

void ClientEngine::run() {
    uint32_t backoff = 1;
    while (!stop_) {
        set_status("connecting");
        std::string err;
        auto c = connect_and_auth(err);
        if (!c) {
            if (stop_) break;
            set_error(err.empty() ? "connect failed" : err);
            set_status("reconnecting");
            for (uint32_t i = 0; i < backoff * 10 && !stop_; ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            backoff = std::min<uint32_t>(backoff * 2, 15);
            continue;
        }
        backoff = 1;
        ensure_tun(c);
        if (stop_) {
            std::lock_guard<std::mutex> g(c->mu);
            c->alive = false;
            if (c->tls) c->tls->close();
            break;
        }
        {
            std::lock_guard<std::mutex> g(conn_mu_);
            conn_ = c;
        }
        {
            std::lock_guard<std::mutex> st(state_mu_);
            snap_.connected = true;
            snap_.rtt_ms = -1;
            snap_.status = "online";
        }
        log_info("connected, ip " + u32_to_ip(c->my_ip));
        net_loop(c);
        {
            std::lock_guard<std::mutex> g(conn_mu_);
            if (conn_ == c) conn_.reset();
        }
        {
            std::lock_guard<std::mutex> g(c->mu);
            c->alive = false;
            if (c->tls) c->tls->close();
        }
        {
            std::lock_guard<std::mutex> st(state_mu_);
            snap_.connected = false;
            snap_.rtt_ms = -1;
        }
        if (!stop_) {
            set_status("reconnecting");
            for (int i = 0; i < 10 && !stop_; ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
    }
    {
        std::lock_guard<std::mutex> g(state_mu_);
        snap_.running = false;
        snap_.connected = false;
        snap_.status = "stopped";
    }
    running_ = false;
}

ClientSnapshot ClientEngine::snapshot() const {
    ClientSnapshot s;
    {
        std::lock_guard<std::mutex> g(state_mu_);
        s = snap_;
    }
    std::shared_ptr<Conn> c;
    {
        std::lock_guard<std::mutex> g(conn_mu_);
        c = conn_;
    }
    if (c) {
        std::lock_guard<std::mutex> g(c->mu);
        s.connected = c->alive;
        s.rx = c->rx;
        s.tx = c->tx;
        s.rtt_ms = c->rtt;
        s.up_kbps = c->up_kbps;
        s.down_kbps = c->down_kbps;
        s.peers.clear();
        for (const auto& [ip, p] : c->peers) {
            PeerView v;
            v.ip = ip;
            v.login = p.info.login;
            v.fingerprint = fingerprint_of(p.info.ed_pk);
            v.rx = p.rx;
            v.tx = p.tx;
            v.rtt_ms = p.rtt;
            v.trusted = p.trusted;
            s.peers.push_back(std::move(v));
        }
    }
    return s;
}

void ClientEngine::set_limits(uint32_t up_kbps, uint32_t down_kbps) {
    limit_up_ = up_kbps;
    limit_down_ = down_kbps;
    {
        std::lock_guard<std::mutex> g(state_mu_);
        snap_.up_kbps = up_kbps;
        snap_.down_kbps = down_kbps;
    }
    std::shared_ptr<Conn> c;
    {
        std::lock_guard<std::mutex> g(conn_mu_);
        c = conn_;
    }
    if (!c) return;
    std::lock_guard<std::mutex> g(c->mu);
    c->up.set_rate(kbps_to_bps(up_kbps));
    c->down.set_rate(kbps_to_bps(down_kbps));
    SetLimitsMsg m{up_kbps, down_kbps};
    send_frame(*c->tls, static_cast<uint8_t>(Msg::SetLimits), serialize(m));
}

}

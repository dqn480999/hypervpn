#include "common/protocol.h"
#include "common/net.h"

#include <cstring>

namespace hvpn {

static constexpr size_t kMaxPeers = 512;
static constexpr size_t kMaxKey = 8192;

void put_peer(Writer& w, const PeerInfo& p) {
    w.u32(p.ip);
    w.str(p.login);
    w.bytes(p.ed_pk);
    w.bytes(p.x_pk);
    w.bytes(p.kem_pk);
    w.bytes(p.sig);
}

bool get_peer(Reader& r, PeerInfo& p) {
    try {
        p.ip = r.u32();
        p.login = r.str(128);
        p.ed_pk = r.bytes(kMaxKey);
        p.x_pk = r.bytes(kMaxKey);
        p.kem_pk = r.bytes(kMaxKey);
        p.sig = r.bytes(kMaxKey);
        return true;
    } catch (const BytesError&) {
        return false;
    }
}

void put_peers(Writer& w, const std::vector<PeerInfo>& peers) {
    w.u32(static_cast<uint32_t>(peers.size()));
    for (const auto& p : peers) put_peer(w, p);
}

bool get_peers(Reader& r, std::vector<PeerInfo>& peers) {
    try {
        uint32_t n = r.u32();
        if (n > kMaxPeers) return false;
        peers.clear();
        peers.reserve(n);
        for (uint32_t i = 0; i < n; ++i) {
            PeerInfo p;
            if (!get_peer(r, p)) return false;
            peers.push_back(std::move(p));
        }
        return true;
    } catch (const BytesError&) {
        return false;
    }
}

std::vector<uint8_t> serialize(const ClientHelloMsg& m) {
    Writer w;
    w.u32(m.version);
    w.str(m.network);
    w.str(m.login);
    w.bytes(m.client_nonce);
    return w.take();
}

bool parse(const std::vector<uint8_t>& b, ClientHelloMsg& m) {
    try {
        Reader r(b);
        m.version = r.u32();
        m.network = r.str(64);
        m.login = r.str(64);
        m.client_nonce = r.bytes(64);
        return r.remaining() == 0;
    } catch (const BytesError&) {
        return false;
    }
}

std::vector<uint8_t> serialize(const ServerHelloMsg& m) {
    Writer w;
    w.u32(m.version);
    w.bytes(m.server_nonce);
    w.u64(m.server_time);
    return w.take();
}

bool parse(const std::vector<uint8_t>& b, ServerHelloMsg& m) {
    try {
        Reader r(b);
        m.version = r.u32();
        m.server_nonce = r.bytes(64);
        m.server_time = r.u64();
        return r.remaining() == 0;
    } catch (const BytesError&) {
        return false;
    }
}

std::vector<uint8_t> serialize(const AuthRequestMsg& m) {
    Writer w;
    w.str(m.password);
    w.bytes(m.ed_pk);
    w.bytes(m.x_pk);
    w.bytes(m.kem_pk);
    w.bytes(m.sig);
    w.bytes(m.peer_sig);
    return w.take();
}

bool parse(const std::vector<uint8_t>& b, AuthRequestMsg& m) {
    try {
        Reader r(b);
        m.password = r.str(512);
        m.ed_pk = r.bytes(kMaxKey);
        m.x_pk = r.bytes(64);
        m.kem_pk = r.bytes(kMaxKey);
        m.sig = r.bytes(256);
        m.peer_sig = r.bytes(256);
        return r.remaining() == 0;
    } catch (const BytesError&) {
        return false;
    }
}

std::vector<uint8_t> serialize(const AuthOkMsg& m) {
    Writer w;
    w.u32(m.ip);
    w.u32(m.mtu);
    w.u32(m.mask);
    w.u64(m.server_time);
    put_peers(w, m.peers);
    return w.take();
}

bool parse(const std::vector<uint8_t>& b, AuthOkMsg& m) {
    try {
        Reader r(b);
        m.ip = r.u32();
        m.mtu = r.u32();
        m.mask = r.u32();
        m.server_time = r.u64();
        return get_peers(r, m.peers) && r.remaining() == 0;
    } catch (const BytesError&) {
        return false;
    }
}

std::vector<uint8_t> serialize(const AuthFailMsg& m) {
    Writer w;
    w.u32(m.code);
    w.str(m.message);
    return w.take();
}

bool parse(const std::vector<uint8_t>& b, AuthFailMsg& m) {
    try {
        Reader r(b);
        m.code = r.u32();
        m.message = r.str(512);
        return r.remaining() == 0;
    } catch (const BytesError&) {
        return false;
    }
}

std::vector<uint8_t> serialize(const PeerListMsg& m) {
    Writer w;
    put_peers(w, m.peers);
    return w.take();
}

bool parse(const std::vector<uint8_t>& b, PeerListMsg& m) {
    try {
        Reader r(b);
        return get_peers(r, m.peers) && r.remaining() == 0;
    } catch (const BytesError&) {
        return false;
    }
}

std::vector<uint8_t> serialize(const PeerLeftMsg& m) {
    Writer w;
    w.u32(m.ip);
    w.str(m.login);
    return w.take();
}

bool parse(const std::vector<uint8_t>& b, PeerLeftMsg& m) {
    try {
        Reader r(b);
        m.ip = r.u32();
        m.login = r.str(128);
        return r.remaining() == 0;
    } catch (const BytesError&) {
        return false;
    }
}

std::vector<uint8_t> serialize(const KeyOfferMsg& m) {
    Writer w;
    w.u32(m.src_ip);
    w.u32(m.dst_ip);
    w.bytes(m.x_pk);
    w.bytes(m.kem_ct);
    w.u8(m.kem_algo);
    w.bytes(m.prefix);
    w.bytes(m.sig);
    return w.take();
}

bool parse(const std::vector<uint8_t>& b, KeyOfferMsg& m) {
    try {
        Reader r(b);
        m.src_ip = r.u32();
        m.dst_ip = r.u32();
        m.x_pk = r.bytes(64);
        m.kem_ct = r.bytes(kMaxKey);
        m.kem_algo = r.u8();
        m.prefix = r.bytes(64);
        m.sig = r.bytes(256);
        return r.remaining() == 0;
    } catch (const BytesError&) {
        return false;
    }
}

std::vector<uint8_t> serialize(const DataFrameMsg& m) {
    Writer w;
    w.u32(m.src_ip);
    w.u32(m.dst_ip);
    w.bytes(m.nonce);
    w.bytes(m.cipher);
    return w.take();
}

bool parse(const std::vector<uint8_t>& b, DataFrameMsg& m) {
    try {
        Reader r(b);
        m.src_ip = r.u32();
        m.dst_ip = r.u32();
        m.nonce = r.bytes(64);
        m.cipher = r.bytes(kMaxFrame);
        return r.remaining() == 0;
    } catch (const BytesError&) {
        return false;
    }
}

std::vector<uint8_t> serialize(const SetLimitsMsg& m) {
    Writer w;
    w.u32(m.up_kbps);
    w.u32(m.down_kbps);
    return w.take();
}

bool parse(const std::vector<uint8_t>& b, SetLimitsMsg& m) {
    try {
        Reader r(b);
        m.up_kbps = r.u32();
        m.down_kbps = r.u32();
        return r.remaining() == 0;
    } catch (const BytesError&) {
        return false;
    }
}

std::vector<uint8_t> serialize(const NoticeMsg& m) {
    Writer w;
    w.str(m.message);
    return w.take();
}

bool parse(const std::vector<uint8_t>& b, NoticeMsg& m) {
    try {
        Reader r(b);
        m.message = r.str(1024);
        return r.remaining() == 0;
    } catch (const BytesError&) {
        return false;
    }
}

std::vector<uint8_t> auth_sign_data(const std::string& network, const std::string& login,
                                    const std::vector<uint8_t>& server_nonce,
                                    const std::vector<uint8_t>& client_nonce,
                                    const std::vector<uint8_t>& ed_pk,
                                    const std::vector<uint8_t>& x_pk,
                                    const std::vector<uint8_t>& kem_pk) {
    Writer w;
    w.str("hvpn-auth-v1");
    w.str(network);
    w.str(login);
    w.bytes(server_nonce);
    w.bytes(client_nonce);
    w.bytes(ed_pk);
    w.bytes(x_pk);
    w.bytes(kem_pk);
    return w.take();
}

std::vector<uint8_t> peer_sign_data(const std::string& network, const std::string& login,
                                    const std::vector<uint8_t>& x_pk,
                                    const std::vector<uint8_t>& kem_pk) {
    Writer w;
    w.str("hvpn-peer-v1");
    w.str(network);
    w.str(login);
    w.bytes(x_pk);
    w.bytes(kem_pk);
    return w.take();
}

std::vector<uint8_t> key_sign_data(uint32_t src_ip, uint32_t dst_ip,
                                   const std::vector<uint8_t>& x_pk,
                                   const std::vector<uint8_t>& kem_ct,
                                   uint8_t kem_algo,
                                   const std::vector<uint8_t>& prefix) {
    Writer w;
    w.str("hvpn-key-v1");
    w.u32(src_ip);
    w.u32(dst_ip);
    w.bytes(x_pk);
    w.bytes(kem_ct);
    w.u8(kem_algo);
    w.bytes(prefix);
    return w.take();
}

std::vector<uint8_t> make_nonce(const std::vector<uint8_t>& prefix, uint64_t counter) {
    std::vector<uint8_t> n(24, 0);
    if (prefix.size() >= 8) std::memcpy(n.data(), prefix.data(), 8);
    for (int i = 0; i < 8; ++i) n[8 + i] = static_cast<uint8_t>(counter >> (56 - i * 8));
    return n;
}

std::vector<uint8_t> make_aad(uint32_t src, uint32_t dst,
                              const std::vector<uint8_t>& prefix, uint64_t counter) {
    Writer w;
    w.u32(src);
    w.u32(dst);
    w.bytes(prefix);
    w.u64(counter);
    return w.take();
}

bool send_frame(TlsConnection& conn, uint8_t type, const std::vector<uint8_t>& body) {
    Writer w;
    w.u32(static_cast<uint32_t>(body.size() + 1));
    w.u8(type);
    w.raw(body.data(), body.size());
    auto data = w.take();
    return conn.write_all(data.data(), data.size());
}

bool send_frame(TlsConnection& conn, uint8_t type, const Writer& wr) {
    return send_frame(conn, type, wr.data());
}

void FrameDecoder::feed(const uint8_t* data, size_t n) {
    buf_.insert(buf_.end(), data, data + n);
}

bool FrameDecoder::next(Frame& f) {
    if (buf_.size() < 5) return false;
    uint32_t len = static_cast<uint32_t>(buf_[0]) << 24 |
                   static_cast<uint32_t>(buf_[1]) << 16 |
                   static_cast<uint32_t>(buf_[2]) << 8 |
                   static_cast<uint32_t>(buf_[3]);
    if (len < 1 || len > kMaxFrame) {
        buf_.clear();
        return false;
    }
    if (buf_.size() < 4 + len) return false;
    f.type = buf_[4];
    f.body.assign(buf_.begin() + 5, buf_.begin() + 4 + len);
    buf_.erase(buf_.begin(), buf_.begin() + 4 + len);
    return true;
}

}

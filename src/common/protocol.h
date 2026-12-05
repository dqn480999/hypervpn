#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "common/bytes.h"

namespace hvpn {

class TlsConnection;

inline constexpr uint32_t kVersion = 1;
inline constexpr uint32_t kMaxFrame = 1u << 20;
inline constexpr uint32_t kMtu = 1400;
inline constexpr const char* kAlpn = "hvpn/1";

enum class Msg : uint8_t {
    ClientHello = 1,
    ServerHello = 2,
    AuthRequest = 3,
    AuthOk = 4,
    AuthFail = 5,
    PeerList = 6,
    PeerJoined = 7,
    PeerLeft = 8,
    KeyOffer = 9,
    Data = 10,
    Ping = 11,
    Pong = 12,
    SetLimits = 13,
    LimitsOk = 14,
    Kick = 15,
    Bye = 16,
    PeerPing = 17,
    PeerPong = 18,
    ServerNotice = 19
};

struct Frame {
    uint8_t type = 0;
    std::vector<uint8_t> body;
};

struct PeerInfo {
    uint32_t ip = 0;
    std::string login;
    std::vector<uint8_t> ed_pk;
    std::vector<uint8_t> x_pk;
    std::vector<uint8_t> kem_pk;
    std::vector<uint8_t> sig;
};

struct ClientHelloMsg {
    uint32_t version = kVersion;
    std::string network;
    std::string login;
    std::vector<uint8_t> client_nonce;
};

struct ServerHelloMsg {
    uint32_t version = kVersion;
    std::vector<uint8_t> server_nonce;
    uint64_t server_time = 0;
};

struct AuthRequestMsg {
    std::string password;
    std::vector<uint8_t> ed_pk;
    std::vector<uint8_t> x_pk;
    std::vector<uint8_t> kem_pk;
    std::vector<uint8_t> sig;
    std::vector<uint8_t> peer_sig;
};

struct AuthOkMsg {
    uint32_t ip = 0;
    uint32_t mtu = kMtu;
    uint32_t mask = 0xffff0000u;
    uint64_t server_time = 0;
    std::vector<PeerInfo> peers;
};

struct AuthFailMsg {
    uint32_t code = 0;
    std::string message;
};

struct PeerListMsg {
    std::vector<PeerInfo> peers;
};

struct PeerLeftMsg {
    uint32_t ip = 0;
    std::string login;
};

struct KeyOfferMsg {
    uint32_t src_ip = 0;
    uint32_t dst_ip = 0;
    std::vector<uint8_t> x_pk;
    std::vector<uint8_t> kem_ct;
    uint8_t kem_algo = 0;
    std::vector<uint8_t> prefix;
    std::vector<uint8_t> sig;
};

struct DataFrameMsg {
    uint32_t src_ip = 0;
    uint32_t dst_ip = 0;
    std::vector<uint8_t> nonce;
    std::vector<uint8_t> cipher;
};

struct SetLimitsMsg {
    uint32_t up_kbps = 0;
    uint32_t down_kbps = 0;
};

struct NoticeMsg {
    std::string message;
};

std::vector<uint8_t> serialize(const ClientHelloMsg& m);
bool parse(const std::vector<uint8_t>& b, ClientHelloMsg& m);
std::vector<uint8_t> serialize(const ServerHelloMsg& m);
bool parse(const std::vector<uint8_t>& b, ServerHelloMsg& m);
std::vector<uint8_t> serialize(const AuthRequestMsg& m);
bool parse(const std::vector<uint8_t>& b, AuthRequestMsg& m);
std::vector<uint8_t> serialize(const AuthOkMsg& m);
bool parse(const std::vector<uint8_t>& b, AuthOkMsg& m);
std::vector<uint8_t> serialize(const AuthFailMsg& m);
bool parse(const std::vector<uint8_t>& b, AuthFailMsg& m);
std::vector<uint8_t> serialize(const PeerListMsg& m);
bool parse(const std::vector<uint8_t>& b, PeerListMsg& m);
std::vector<uint8_t> serialize(const PeerLeftMsg& m);
bool parse(const std::vector<uint8_t>& b, PeerLeftMsg& m);
std::vector<uint8_t> serialize(const KeyOfferMsg& m);
bool parse(const std::vector<uint8_t>& b, KeyOfferMsg& m);
std::vector<uint8_t> serialize(const DataFrameMsg& m);
bool parse(const std::vector<uint8_t>& b, DataFrameMsg& m);
std::vector<uint8_t> serialize(const SetLimitsMsg& m);
bool parse(const std::vector<uint8_t>& b, SetLimitsMsg& m);
std::vector<uint8_t> serialize(const NoticeMsg& m);
bool parse(const std::vector<uint8_t>& b, NoticeMsg& m);

void put_peer(Writer& w, const PeerInfo& p);
bool get_peer(Reader& r, PeerInfo& p);
void put_peers(Writer& w, const std::vector<PeerInfo>& peers);
bool get_peers(Reader& r, std::vector<PeerInfo>& peers);

std::vector<uint8_t> auth_sign_data(const std::string& network, const std::string& login,
                                    const std::vector<uint8_t>& server_nonce,
                                    const std::vector<uint8_t>& client_nonce,
                                    const std::vector<uint8_t>& ed_pk,
                                    const std::vector<uint8_t>& x_pk,
                                    const std::vector<uint8_t>& kem_pk);
std::vector<uint8_t> peer_sign_data(const std::string& network, const std::string& login,
                                    const std::vector<uint8_t>& x_pk,
                                    const std::vector<uint8_t>& kem_pk);
std::vector<uint8_t> key_sign_data(uint32_t src_ip, uint32_t dst_ip,
                                   const std::vector<uint8_t>& x_pk,
                                   const std::vector<uint8_t>& kem_ct,
                                   uint8_t kem_algo,
                                   const std::vector<uint8_t>& prefix);

std::vector<uint8_t> make_nonce(const std::vector<uint8_t>& prefix, uint64_t counter);
std::vector<uint8_t> make_aad(uint32_t src, uint32_t dst,
                              const std::vector<uint8_t>& prefix, uint64_t counter);

bool send_frame(TlsConnection& conn, uint8_t type, const std::vector<uint8_t>& body);
bool send_frame(TlsConnection& conn, uint8_t type, const Writer& w);

class FrameDecoder {
public:
    void feed(const uint8_t* data, size_t n);
    bool next(Frame& f);
    size_t buffered() const { return buf_.size(); }
    void clear() { buf_.clear(); }

private:
    std::vector<uint8_t> buf_;
};

}

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>

struct ssl_ctx_st;
struct ssl_st;

namespace hvpn {

struct TlsClientOptions {
    std::string ca_file;
    bool insecure = false;
    std::string pin_sha256;
    std::string alpn = "hvpn/1";
};

class TlsConnection {
public:
    ~TlsConnection();
    TlsConnection(const TlsConnection&) = delete;
    TlsConnection& operator=(const TlsConnection&) = delete;

    int read_some(void* buf, size_t n, int timeout_ms);
    bool write_all(const void* buf, size_t n);
    void close();
    std::string peer_spki_sha256() const;
    bool valid() const { return ssl_ != nullptr; }
    intptr_t handle() const { return fd_; }

    static TlsConnection* connect(const std::string& host, uint16_t port,
                                  const TlsClientOptions& opt, std::string& err,
                                  const std::string& sni = "");
    static TlsConnection* accept(ssl_ctx_st* ctx, intptr_t fd, std::string& err);
    static TlsConnection* handshake(ssl_ctx_st* ctx, intptr_t fd, std::string& err);

private:
    friend class TlsServer;
    TlsConnection(ssl_st* ssl, intptr_t fd) : ssl_(ssl), fd_(fd) {}
    ssl_st* ssl_;
    intptr_t fd_;
    ssl_ctx_st* ctx_owner_ = nullptr;
    std::mutex write_mu_;
};

class TlsServer {
public:
    TlsServer() = default;
    ~TlsServer();
    TlsServer(const TlsServer&) = delete;
    TlsServer& operator=(const TlsServer&) = delete;

    bool start(const std::string& cert_file, const std::string& key_file,
               const std::string& host, uint16_t port, std::string& err);
    TlsConnection* accept(std::string& err);
    intptr_t accept_fd(std::string& err);
    ssl_ctx_st* context() const { return ctx_; }
    void stop();
    uint16_t port() const { return port_; }

private:
    ssl_ctx_st* ctx_ = nullptr;
    std::atomic<intptr_t> fd_{-1};
    uint16_t port_ = 0;
};

bool net_init();
void net_cleanup();
intptr_t tcp_listen(const std::string& host, uint16_t port, uint16_t& actual, std::string& err);
intptr_t tcp_connect(const std::string& host, uint16_t port, int timeout_ms, std::string& err);
void socket_close(intptr_t fd);
std::string socket_error();
bool udp_discover_lan(uint16_t port, std::string& host, int timeout_ms);

}

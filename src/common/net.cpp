#include "common/net.h"
#include "common/log.h"
#include "common/util.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/evp.h>

#include <cstring>
#include <vector>

#ifdef HVPN_WINDOWS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
using sock_t = SOCKET;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using sock_t = int;
#endif

namespace hvpn {

static std::string ssl_error_string() {
    unsigned long e = ERR_get_error();
    if (!e) return "tls error";
    char buf[256];
    ERR_error_string_n(e, buf, sizeof(buf));
    return buf;
}

bool net_init() {
#ifdef HVPN_WINDOWS
    static bool done = false;
    if (!done) {
        WSADATA w{};
        if (WSAStartup(MAKEWORD(2, 2), &w) != 0) return false;
        done = true;
    }
#endif
    static bool ssl_done = false;
    if (!ssl_done) {
        OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, nullptr);
        ssl_done = true;
    }
    return true;
}

void net_cleanup() {
#ifdef HVPN_WINDOWS
    WSACleanup();
#endif
}

std::string socket_error() {
#ifdef HVPN_WINDOWS
    return "socket error " + std::to_string(WSAGetLastError());
#else
    return std::strerror(errno);
#endif
}

void socket_close(intptr_t fd) {
    if (fd < 0) return;
#ifdef HVPN_WINDOWS
    closesocket(static_cast<SOCKET>(fd));
#else
    ::close(static_cast<int>(fd));
#endif
}

static bool private_v4(uint32_t ip) {
    return (ip >> 24) == 10 || (ip >> 24) == 127 ||
           (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8 ||
           (ip >> 16) == 0xa9fe;
}

bool udp_discover_lan(uint16_t port, std::string& host, int timeout_ms) {
    net_init();
    sock_t s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == static_cast<sock_t>(-1)) return false;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&one), sizeof(one));
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
    unsigned char query[8] = {'H', 'V', 'D', '1', 0, 0, 0, 0};
    uint64_t salt = mono_ms() ^ (reinterpret_cast<uintptr_t>(&s));
    for (int i = 0; i < 4; ++i) query[4 + i] = static_cast<unsigned char>(salt >> (i * 8));
    sockaddr_in broadcast{};
    broadcast.sin_family = AF_INET;
    broadcast.sin_port = htons(port);
    broadcast.sin_addr.s_addr = INADDR_BROADCAST;
    sendto(s, reinterpret_cast<const char*>(query), sizeof(query), 0,
           reinterpret_cast<sockaddr*>(&broadcast), sizeof(broadcast));
    sockaddr_in loop{};
    loop.sin_family = AF_INET;
    loop.sin_port = htons(port);
    loop.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sendto(s, reinterpret_cast<const char*>(query), sizeof(query), 0,
           reinterpret_cast<sockaddr*>(&loop), sizeof(loop));
    bool found = false;
    uint64_t deadline = mono_ms() + static_cast<uint64_t>(timeout_ms);
    unsigned char reply[64];
    while (!found && mono_ms() < deadline) {
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(s, &rf);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 100000;
#ifdef HVPN_WINDOWS
        int sel = select(0, &rf, nullptr, nullptr, &tv);
#else
        int sel = select(s + 1, &rf, nullptr, nullptr, &tv);
#endif
        if (sel <= 0) continue;
        sockaddr_in from{};
#ifdef HVPN_WINDOWS
        int flen = sizeof(from);
#else
        socklen_t flen = sizeof(from);
#endif
        int n = recvfrom(s, reinterpret_cast<char*>(reply), sizeof(reply), 0,
                         reinterpret_cast<sockaddr*>(&from), &flen);
        if (n < 8) continue;
        if (std::memcmp(reply, "HVR1", 4) != 0) continue;
        if (std::memcmp(reply + 4, query + 4, 4) != 0) continue;
        uint32_t ip = ntohl(from.sin_addr.s_addr);
        if (!private_v4(ip)) continue;
        char buf[32] = {};
        if (!inet_ntop(AF_INET, &from.sin_addr, buf, sizeof(buf))) continue;
        host = buf;
        found = true;
    }
    socket_close(static_cast<intptr_t>(s));
    return found;
}

static void set_timeouts(intptr_t fd, int ms) {
    sock_t s = static_cast<sock_t>(fd);
#ifdef HVPN_WINDOWS
    DWORD t = static_cast<DWORD>(ms);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&t), sizeof(t));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&t), sizeof(t));
#else
    timeval tv{};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

static void set_keepalive(intptr_t fd) {
    sock_t s = static_cast<sock_t>(fd);
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, reinterpret_cast<const char*>(&one), sizeof(one));
#ifdef TCP_NODELAY
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
#endif
}

intptr_t tcp_listen(const std::string& host, uint16_t port, uint16_t& actual, std::string& err) {
    net_init();
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    addrinfo* res = nullptr;
    std::string p = std::to_string(port);
    if (getaddrinfo(host.empty() ? nullptr : host.c_str(), p.c_str(), &hints, &res) != 0) {
        err = "resolve failed";
        return -1;
    }
    intptr_t fd = -1;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        sock_t s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == static_cast<sock_t>(-1)) continue;
        int one = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
        if (bind(s, ai->ai_addr, static_cast<int>(ai->ai_addrlen)) == 0 &&
            listen(s, 128) == 0) {
            fd = static_cast<intptr_t>(s);
            break;
        }
        socket_close(static_cast<intptr_t>(s));
    }
    freeaddrinfo(res);
    if (fd < 0) {
        err = socket_error();
        return -1;
    }
    sockaddr_in addr{};
#ifdef HVPN_WINDOWS
    int len = sizeof(addr);
#else
    socklen_t len = sizeof(addr);
#endif
    if (getsockname(static_cast<sock_t>(fd), reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
        actual = ntohs(addr.sin_port);
    } else {
        actual = port;
    }
    return fd;
}

intptr_t tcp_connect(const std::string& host, uint16_t port, int timeout_ms, std::string& err) {
    net_init();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    std::string p = std::to_string(port);
    if (getaddrinfo(host.c_str(), p.c_str(), &hints, &res) != 0) {
        err = "resolve failed";
        return -1;
    }
    intptr_t fd = -1;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        sock_t s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == static_cast<sock_t>(-1)) continue;
#ifdef HVPN_WINDOWS
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
#else
        int flags = fcntl(s, F_GETFL, 0);
        fcntl(s, F_SETFL, flags | O_NONBLOCK);
#endif
        int r = connect(s, ai->ai_addr, static_cast<int>(ai->ai_addrlen));
        bool ok = r == 0;
        if (!ok) {
#ifdef HVPN_WINDOWS
            ok = WSAGetLastError() == WSAEWOULDBLOCK;
#else
            ok = errno == EINPROGRESS;
#endif
        }
        if (ok && r != 0) {
            fd_set wf;
            FD_ZERO(&wf);
            FD_SET(s, &wf);
            timeval tv{};
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
#ifdef HVPN_WINDOWS
            int sel = select(0, nullptr, &wf, nullptr, &tv);
#else
            int sel = select(s + 1, nullptr, &wf, nullptr, &tv);
#endif
            if (sel > 0) {
                int soerr = 0;
#ifdef HVPN_WINDOWS
                int sl = sizeof(soerr);
#else
                socklen_t sl = sizeof(soerr);
#endif
                getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soerr), &sl);
                ok = soerr == 0;
            } else {
                ok = false;
            }
        }
        if (ok) {
#ifdef HVPN_WINDOWS
            u_long bl = 0;
            ioctlsocket(s, FIONBIO, &bl);
#else
            int flags2 = fcntl(s, F_GETFL, 0);
            fcntl(s, F_SETFL, flags2 & ~O_NONBLOCK);
#endif
            fd = static_cast<intptr_t>(s);
            break;
        }
        socket_close(static_cast<intptr_t>(s));
    }
    freeaddrinfo(res);
    if (fd < 0) {
        err = socket_error();
        return -1;
    }
    set_keepalive(fd);
    set_timeouts(fd, 1000);
    return fd;
}

static ssl_ctx_st* make_server_ctx(const std::string& cert, const std::string& key, std::string& err) {
    ssl_ctx_st* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        err = ssl_error_string();
        return nullptr;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET);
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
    if (!SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519")) {
        SSL_CTX_set1_groups_list(ctx, "X25519");
    }
    if (SSL_CTX_use_certificate_chain_file(ctx, cert.c_str()) != 1) {
        err = "certificate: " + ssl_error_string();
        SSL_CTX_free(ctx);
        return nullptr;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key.c_str(), SSL_FILETYPE_PEM) != 1) {
        err = "private key: " + ssl_error_string();
        SSL_CTX_free(ctx);
        return nullptr;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        err = "private key mismatch";
        SSL_CTX_free(ctx);
        return nullptr;
    }
    SSL_CTX_set_alpn_select_cb(ctx, [](SSL*, const unsigned char** out, unsigned char* outlen,
                                       const unsigned char* in, unsigned int inlen, void*) -> int {
        static const unsigned char proto[] = "hvpn/1";
        if (SSL_select_next_proto(const_cast<unsigned char**>(out), outlen, proto,
                                  sizeof(proto) - 1, in, inlen) == OPENSSL_NPN_NEGOTIATED) {
            return SSL_TLSEXT_ERR_OK;
        }
        return SSL_TLSEXT_ERR_NOACK;
    }, nullptr);
    return ctx;
}

#ifdef HVPN_WINDOWS
static bool load_windows_roots(SSL_CTX* ctx) {
    HCERTSTORE store = CertOpenSystemStoreA(0, "ROOT");
    if (!store) return false;
    X509_STORE* xstore = SSL_CTX_get_cert_store(ctx);
    bool any = false;
    PCCERT_CONTEXT cert = nullptr;
    while ((cert = CertEnumCertificatesInStore(store, cert)) != nullptr) {
        const unsigned char* der = cert->pbCertEncoded;
        X509* x = d2i_X509(nullptr, &der, static_cast<long>(cert->cbCertEncoded));
        if (x) {
            if (X509_STORE_add_cert(xstore, x) == 1) any = true;
            X509_free(x);
        }
    }
    CertCloseStore(store, 0);
    return any;
}
#endif

static ssl_ctx_st* make_client_ctx(const TlsClientOptions& opt, std::string& err) {
    ssl_ctx_st* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        err = ssl_error_string();
        return nullptr;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
    if (!SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519")) {
        SSL_CTX_set1_groups_list(ctx, "X25519");
    }
    if (opt.insecure) {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
        bool loaded = false;
        if (!opt.ca_file.empty()) {
            loaded = SSL_CTX_load_verify_locations(ctx, opt.ca_file.c_str(), nullptr) == 1;
        }
        if (!loaded) {
            loaded = SSL_CTX_set_default_verify_paths(ctx) == 1;
        }
#ifdef HVPN_WINDOWS
        if (load_windows_roots(ctx)) loaded = true;
#endif
        if (!loaded) {
            err = "no CA store";
            SSL_CTX_free(ctx);
            return nullptr;
        }
    }
    return ctx;
}

TlsServer::~TlsServer() {
    stop();
    if (ctx_) SSL_CTX_free(ctx_);
}

bool TlsServer::start(const std::string& cert_file, const std::string& key_file,
                      const std::string& host, uint16_t port, std::string& err) {
    ctx_ = make_server_ctx(cert_file, key_file, err);
    if (!ctx_) return false;
    uint16_t actual = 0;
    intptr_t fd = tcp_listen(host, port, actual, err);
    if (fd < 0) {
        SSL_CTX_free(ctx_);
        ctx_ = nullptr;
        return false;
    }
    fd_ = fd;
    port_ = actual;
    return true;
}

void TlsServer::stop() {
    intptr_t fd = fd_.exchange(-1);
    if (fd >= 0) {
#ifdef HVPN_WINDOWS
        shutdown(static_cast<SOCKET>(fd), SD_BOTH);
#else
        shutdown(static_cast<int>(fd), SHUT_RDWR);
#endif
        socket_close(fd);
    }
}

intptr_t TlsServer::accept_fd(std::string& err) {
    intptr_t listen_fd = fd_.load();
    if (listen_fd < 0) {
        err = "listener closed";
        return -1;
    }
    sock_t s = ::accept(static_cast<sock_t>(listen_fd), nullptr, nullptr);
    if (s == static_cast<sock_t>(-1)) {
        err = socket_error();
        return -1;
    }
    intptr_t fd = static_cast<intptr_t>(s);
    set_keepalive(fd);
    set_timeouts(fd, 1000);
    return fd;
}

TlsConnection* TlsConnection::handshake(ssl_ctx_st* ctx, intptr_t fd, std::string& err) {
    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        err = ssl_error_string();
        socket_close(fd);
        return nullptr;
    }
    set_timeouts(fd, 10000);
    SSL_set_fd(ssl, static_cast<int>(fd));
    if (SSL_accept(ssl) != 1) {
        err = ssl_error_string();
        SSL_free(ssl);
        socket_close(fd);
        return nullptr;
    }
    set_timeouts(fd, 1000);
    return new TlsConnection(ssl, fd);
}

TlsConnection* TlsServer::accept(std::string& err) {
    intptr_t fd = accept_fd(err);
    if (fd < 0) return nullptr;
    return TlsConnection::handshake(ctx_, fd, err);
}

TlsConnection::~TlsConnection() {
    close();
    if (ctx_owner_) SSL_CTX_free(ctx_owner_);
}

void TlsConnection::close() {
    if (ssl_) {
        SSL_shutdown(ssl_);
        SSL_free(ssl_);
        ssl_ = nullptr;
    }
    if (fd_ >= 0) {
        socket_close(fd_);
        fd_ = -1;
    }
}

int TlsConnection::read_some(void* buf, size_t n, int timeout_ms) {
    if (!ssl_) return -1;
    set_timeouts(fd_, timeout_ms);
    int r = SSL_read(ssl_, buf, static_cast<int>(n));
    if (r > 0) return r;
    int e = SSL_get_error(ssl_, r);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) return 0;
    if (e == SSL_ERROR_SYSCALL) {
#ifdef HVPN_WINDOWS
        int err = WSAGetLastError();
        if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK || err == WSAEINTR) return 0;
#else
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
#endif
    }
    return -1;
}

bool TlsConnection::write_all(const void* buf, size_t n) {
    if (!ssl_) return false;
    std::lock_guard<std::mutex> g(write_mu_);
    const auto* p = static_cast<const unsigned char*>(buf);
    size_t off = 0;
    while (off < n) {
        int r = SSL_write(ssl_, p + off, static_cast<int>(n - off));
        if (r <= 0) {
            int e = SSL_get_error(ssl_, r);
            if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) continue;
            return false;
        }
        off += static_cast<size_t>(r);
    }
    return true;
}

std::string TlsConnection::peer_spki_sha256() const {
    if (!ssl_) return {};
    X509* cert = SSL_get1_peer_certificate(ssl_);
    if (!cert) return {};
    const X509_PUBKEY* pub = X509_get_X509_PUBKEY(cert);
    unsigned char* der = nullptr;
    int n = pub ? i2d_X509_PUBKEY(pub, &der) : -1;
    std::string out;
    if (n > 0) {
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int dl = 0;
        if (EVP_Digest(der, static_cast<size_t>(n), digest, &dl, EVP_sha256(), nullptr) == 1) {
            out = hex_encode(digest, dl);
        }
        OPENSSL_free(der);
    }
    X509_free(cert);
    return out;
}

TlsConnection* TlsConnection::connect(const std::string& host, uint16_t port,
                                      const TlsClientOptions& opt, std::string& err,
                                      const std::string& sni) {
    std::string verify_host = sni.empty() ? host : sni;
    intptr_t fd = tcp_connect(host, port, 10000, err);
    if (fd < 0) return nullptr;
    ssl_ctx_st* ctx = make_client_ctx(opt, err);
    if (!ctx) {
        socket_close(fd);
        return nullptr;
    }
    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        err = ssl_error_string();
        SSL_CTX_free(ctx);
        socket_close(fd);
        return nullptr;
    }
    SSL_set_fd(ssl, static_cast<int>(fd));
    SSL_set_tlsext_host_name(ssl, verify_host.c_str());
    if (!opt.insecure) {
        unsigned char ipbuf[16];
        if (inet_pton(AF_INET, verify_host.c_str(), ipbuf) == 1) {
            X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), verify_host.c_str());
        } else {
#if OPENSSL_VERSION_NUMBER >= 0x40000000L
            SSL_set1_dnsname(ssl, verify_host.c_str());
#else
            SSL_set1_host(ssl, verify_host.c_str());
#endif
        }
    }
    if (!opt.alpn.empty()) {
        std::string alpn = opt.alpn;
        std::vector<unsigned char> wire;
        wire.push_back(static_cast<unsigned char>(alpn.size()));
        wire.insert(wire.end(), alpn.begin(), alpn.end());
        SSL_set_alpn_protos(ssl, wire.data(), static_cast<unsigned int>(wire.size()));
    }
    if (SSL_connect(ssl) != 1) {
        std::string e = ssl_error_string();
        if (e.find("unexpected eof") != std::string::npos ||
            e.find("unexpected EOF") != std::string::npos) {
            e = "connection closed during TLS handshake: wrong port or not a HyperVPN relay";
        }
        err = e;
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        socket_close(fd);
        return nullptr;
    }
    auto* conn = new TlsConnection(ssl, fd);
    conn->ctx_owner_ = ctx;
    if (!opt.pin_sha256.empty()) {
        std::string got = conn->peer_spki_sha256();
        if (lower(got) != lower(opt.pin_sha256)) {
            err = "certificate pin mismatch";
            delete conn;
            return nullptr;
        }
    }
    set_timeouts(fd, 1000);
    return conn;
}

}

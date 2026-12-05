#include "common/crypto.h"
#include "common/util.h"

#include <sodium.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <cstdlib>
#include <cstring>

namespace hvpn {

void crypto_init() {
    static bool done = false;
    if (!done) {
        if (sodium_init() < 0) {
            std::abort();
        }
        done = true;
    }
}

std::vector<uint8_t> random_bytes(size_t n) {
    std::vector<uint8_t> v(n);
    if (n) randombytes_buf(v.data(), n);
    return v;
}

Identity identity_generate() {
    crypto_init();
    Identity id;
    id.pk.resize(crypto_sign_PUBLICKEYBYTES);
    id.sk.resize(crypto_sign_SECRETKEYBYTES);
    crypto_sign_keypair(id.pk.data(), id.sk.data());
    return id;
}

bool identity_save(const std::filesystem::path& p, const Identity& id) {
    if (!id.valid()) return false;
    std::string s = hex_encode(id.pk.data(), id.pk.size()) + "\n" + hex_encode(id.sk.data(), id.sk.size()) + "\n";
    return write_file(p, s, 0600);
}

bool identity_load(const std::filesystem::path& p, Identity& id) {
    std::string s = read_file(p);
    auto lines = split(s, '\n');
    if (lines.size() < 2) return false;
    id.pk = hex_decode(trim(lines[0]));
    id.sk = hex_decode(trim(lines[1]));
    return id.valid();
}

bool ed_sign(const Identity& id, std::span<const uint8_t> data, std::vector<uint8_t>& sig) {
    if (!id.valid()) return false;
    sig.resize(crypto_sign_BYTES);
    unsigned long long len = 0;
    if (crypto_sign_detached(sig.data(), &len, data.data(), data.size(), id.sk.data()) != 0) return false;
    sig.resize(len);
    return true;
}

bool ed_verify(std::span<const uint8_t> pk, std::span<const uint8_t> data, std::span<const uint8_t> sig) {
    if (pk.size() != crypto_sign_PUBLICKEYBYTES || sig.size() != crypto_sign_BYTES) return false;
    return crypto_sign_verify_detached(sig.data(), data.data(), data.size(), pk.data()) == 0;
}

XKey x_generate() {
    crypto_init();
    XKey k;
    k.pk.resize(crypto_scalarmult_curve25519_BYTES);
    k.sk.resize(crypto_scalarmult_curve25519_SCALARBYTES);
    crypto_box_keypair(k.pk.data(), k.sk.data());
    return k;
}

bool x_shared(std::vector<uint8_t>& out, std::span<const uint8_t> sk, std::span<const uint8_t> pk) {
    if (sk.size() != 32 || pk.size() != 32) return false;
    out.resize(32);
    return crypto_scalarmult_curve25519(out.data(), sk.data(), pk.data()) == 0;
}

static EVP_PKEY* kem_public_from_der(std::span<const uint8_t> der) {
    const unsigned char* p = der.data();
    return d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size()));
}

static EVP_PKEY* kem_private_from_der(std::span<const uint8_t> der) {
    const unsigned char* p = der.data();
    return d2i_AutoPrivateKey(nullptr, &p, static_cast<long>(der.size()));
}

bool kem_available() {
    static int available = -1;
    if (available < 0) {
        EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr);
        available = ctx ? 1 : 0;
        EVP_PKEY_CTX_free(ctx);
    }
    return available == 1;
}

KemKey kem_generate() {
    KemKey k;
    if (!kem_available()) return k;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr);
    if (!ctx) return k;
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_generate(ctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        return k;
    }
    unsigned char* der = nullptr;
    int n = i2d_PrivateKey(pkey, &der);
    if (n > 0) {
        k.priv.assign(der, der + n);
        OPENSSL_free(der);
    }
    der = nullptr;
    n = i2d_PUBKEY(pkey, &der);
    if (n > 0) {
        k.pub.assign(der, der + n);
        OPENSSL_free(der);
    }
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    if (k.pub.empty() || k.priv.empty()) return {};
    return k;
}

bool kem_encaps(std::span<const uint8_t> pub, std::vector<uint8_t>& ct, std::vector<uint8_t>& ss) {
    if (pub.empty()) return false;
    EVP_PKEY* pkey = kem_public_from_der(pub);
    if (!pkey) return false;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
    bool ok = false;
    if (ctx && EVP_PKEY_encapsulate_init(ctx, nullptr) > 0) {
        size_t ctlen = 0;
        size_t sslen = 0;
        if (EVP_PKEY_encapsulate(ctx, nullptr, &ctlen, nullptr, &sslen) > 0) {
            ct.resize(ctlen);
            ss.resize(sslen);
            if (EVP_PKEY_encapsulate(ctx, ct.data(), &ctlen, ss.data(), &sslen) > 0) {
                ct.resize(ctlen);
                ss.resize(sslen);
                ok = true;
            }
        }
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

bool kem_decaps(std::span<const uint8_t> priv, std::span<const uint8_t> ct, std::vector<uint8_t>& ss) {
    if (priv.empty() || ct.empty()) return false;
    EVP_PKEY* pkey = kem_private_from_der(priv);
    if (!pkey) return false;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr);
    bool ok = false;
    if (ctx && EVP_PKEY_decapsulate_init(ctx, nullptr) > 0) {
        size_t sslen = 0;
        if (EVP_PKEY_decapsulate(ctx, nullptr, &sslen, ct.data(), ct.size()) > 0) {
            ss.resize(sslen);
            if (EVP_PKEY_decapsulate(ctx, ss.data(), &sslen, ct.data(), ct.size()) > 0) {
                ss.resize(sslen);
                ok = true;
            }
        }
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

void hash_parts(std::vector<uint8_t>& out, const std::vector<std::span<const uint8_t>>& parts, size_t out_len) {
    crypto_generichash_state st;
    crypto_generichash_init(&st, nullptr, 0, out_len);
    for (const auto& p : parts) {
        if (!p.empty()) crypto_generichash_update(&st, p.data(), p.size());
    }
    out.resize(out_len);
    crypto_generichash_final(&st, out.data(), out_len);
}

bool aead_encrypt(std::span<const uint8_t> key, std::span<const uint8_t> nonce,
                  std::span<const uint8_t> aad, std::span<const uint8_t> plain,
                  std::vector<uint8_t>& out) {
    if (key.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES ||
        nonce.size() != crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) return false;
    out.resize(plain.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(out.data(), &len, plain.data(), plain.size(),
                                                   aad.data(), aad.size(), nullptr,
                                                   nonce.data(), key.data()) != 0) return false;
    out.resize(len);
    return true;
}

bool aead_decrypt(std::span<const uint8_t> key, std::span<const uint8_t> nonce,
                  std::span<const uint8_t> aad, std::span<const uint8_t> cipher,
                  std::vector<uint8_t>& out) {
    if (key.size() != crypto_aead_xchacha20poly1305_ietf_KEYBYTES ||
        nonce.size() != crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) return false;
    if (cipher.size() < crypto_aead_xchacha20poly1305_ietf_ABYTES) return false;
    out.resize(cipher.size() - crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(out.data(), &len, nullptr, cipher.data(), cipher.size(),
                                                   aad.data(), aad.size(), nonce.data(), key.data()) != 0) return false;
    out.resize(len);
    return true;
}

bool password_hash(const std::string& password, std::string& out) {
    crypto_init();
    char buf[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(buf, password.c_str(), password.size(),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) return false;
    out = buf;
    return true;
}

bool password_verify(const std::string& hash, const std::string& password) {
    crypto_init();
    return crypto_pwhash_str_verify(hash.c_str(), password.c_str(), password.size()) == 0;
}

bool ct_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) {
    if (a.size() != b.size()) return false;
    return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

void secure_zero(void* p, size_t n) {
    if (p && n) sodium_memzero(p, n);
}

}

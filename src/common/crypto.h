#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <vector>

namespace hvpn {

void crypto_init();
std::vector<uint8_t> random_bytes(size_t n);

struct Identity {
    std::vector<uint8_t> pk;
    std::vector<uint8_t> sk;
    bool valid() const { return pk.size() == 32 && sk.size() == 64; }
};

Identity identity_generate();
bool identity_save(const std::filesystem::path& p, const Identity& id);
bool identity_load(const std::filesystem::path& p, Identity& id);
bool ed_sign(const Identity& id, std::span<const uint8_t> data, std::vector<uint8_t>& sig);
bool ed_verify(std::span<const uint8_t> pk, std::span<const uint8_t> data, std::span<const uint8_t> sig);

struct XKey {
    std::vector<uint8_t> pk;
    std::vector<uint8_t> sk;
    bool valid() const { return pk.size() == 32 && sk.size() == 32; }
};

XKey x_generate();
bool x_shared(std::vector<uint8_t>& out, std::span<const uint8_t> sk, std::span<const uint8_t> pk);

struct KemKey {
    std::vector<uint8_t> pub;
    std::vector<uint8_t> priv;
    bool valid() const { return !pub.empty() && !priv.empty(); }
};

bool kem_available();
KemKey kem_generate();
bool kem_encaps(std::span<const uint8_t> pub, std::vector<uint8_t>& ct, std::vector<uint8_t>& ss);
bool kem_decaps(std::span<const uint8_t> priv, std::span<const uint8_t> ct, std::vector<uint8_t>& ss);

void hash_parts(std::vector<uint8_t>& out, const std::vector<std::span<const uint8_t>>& parts, size_t out_len = 32);
bool aead_encrypt(std::span<const uint8_t> key, std::span<const uint8_t> nonce,
                  std::span<const uint8_t> aad, std::span<const uint8_t> plain,
                  std::vector<uint8_t>& out);
bool aead_decrypt(std::span<const uint8_t> key, std::span<const uint8_t> nonce,
                  std::span<const uint8_t> aad, std::span<const uint8_t> cipher,
                  std::vector<uint8_t>& out);

bool password_hash(const std::string& password, std::string& out);
bool password_verify(const std::string& hash, const std::string& password);
bool ct_equal(std::span<const uint8_t> a, std::span<const uint8_t> b);
void secure_zero(void* p, size_t n);

}

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::shared::crypto {

struct X25519KeyPair {
  static constexpr size_t kKeyBytes = 32;

  std::array<uint8_t, kKeyBytes> public_key{};
  SecureByteBuffer secret_key;

  static X25519KeyPair generate();
};

// Computes X25519 Diffie-Hellman shared secret (rejects low-order all-zero outputs).
std::optional<SecureByteBuffer> x25519_shared_secret(
    const SecureByteBuffer& own_secret_key,
    std::span<const uint8_t> peer_public_key);

// RFC 5869 HKDF-SHA256 via OpenSSL 3.x EVP_KDF.
std::optional<SecureByteBuffer> hkdf_sha256(
    std::span<const uint8_t> ikm,
    std::span<const uint8_t> salt,
    std::span<const uint8_t> info,
    size_t output_len);

// SHA-256 digest via OpenSSL 3.x EVP_Digest.
std::array<uint8_t, 32> sha256_digest(std::span<const uint8_t> data);
std::string sha256_hex(std::span<const uint8_t> data);

}  // namespace teleneko::shared::crypto

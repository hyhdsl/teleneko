#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::shared::crypto {

// XChaCha20-Poly1305 (libsodium IETF construction) — used for Track A content,
// Track A group DEK wrap, and Track B Double Ratchet message encryption.
class XChaCha20Poly1305Cipher {
 public:
  static constexpr size_t kKeyBytes = 32;
  static constexpr size_t kNonceBytes = 24;
  static constexpr size_t kTagBytes = 16;

  static std::array<uint8_t, kNonceBytes> generate_nonce();

  static std::optional<std::vector<uint8_t>> encrypt(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce,
      std::span<const uint8_t> plaintext,
      std::span<const uint8_t> aad);

  static std::optional<SecureByteBuffer> decrypt(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce,
      std::span<const uint8_t> ciphertext_with_tag,
      std::span<const uint8_t> aad);
};

// AES-256-GCM (OpenSSL 3.x EVP) — used for Tenant Audit Key (TAK_pub) DEK wrapping.
class Aes256GcmCipher {
 public:
  static constexpr size_t kKeyBytes = 32;
  static constexpr size_t kIvBytes = 12;
  static constexpr size_t kTagBytes = 16;

  static std::array<uint8_t, kIvBytes> generate_iv();

  // Returns ciphertext || tag(16B).
  static std::optional<std::vector<uint8_t>> encrypt(
      std::span<const uint8_t> key,
      std::span<const uint8_t> iv,
      std::span<const uint8_t> plaintext,
      std::span<const uint8_t> aad);

  static std::optional<SecureByteBuffer> decrypt(
      std::span<const uint8_t> key,
      std::span<const uint8_t> iv,
      std::span<const uint8_t> ciphertext_with_tag,
      std::span<const uint8_t> aad);
};

}  // namespace teleneko::shared::crypto

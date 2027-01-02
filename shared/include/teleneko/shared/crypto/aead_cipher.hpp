/**
 * @file aead_cipher.hpp
 * @brief Authenticated encryption with associated data (AEAD) primitives for Track A and Track B.
 *
 * Provides two AEAD constructions backed by vetted native cryptographic libraries:
 * - XChaCha20Poly1305Cipher (libsodium IETF): 256-bit key, 192-bit random nonce (safe for
 *   random generation without collision risk), 128-bit Poly1305 tag. Used for Track A content,
 *   Track A group DEK wrapping, and Track B Double Ratchet messages.
 * - Aes256GcmCipher (OpenSSL 3.x EVP): 256-bit key, 96-bit IV, 128-bit GMAC tag. Used for
 *   wrapping Track A DEKs under ephemeral keys derived from the offline Tenant Audit Key (`TAK_pub`).
 *
 * @note Security invariant: Decryption failures scrub candidate plaintext memory immediately
 *       (`SecureByteBuffer` / `sodium_memzero`) before returning `std::nullopt`.
 * @note Thread-safety: Both cipher classes expose stateless static methods safe for concurrent use.
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::shared::crypto {

/**
 * @brief Stateless, thread-safe XChaCha20-Poly1305 AEAD wrapper (libsodium IETF construction).
 *
 * Used for Track A message payloads, Track A group DEK wrapping, epoch key sealing, and
 * Track B Double Ratchet message encryption. Returned decrypted plaintexts are wrapped in
 * SecureByteBuffer so sensitive data is automatically zeroized on destruction.
 */
class XChaCha20Poly1305Cipher {
 public:
  static constexpr size_t kKeyBytes = 32;    ///< 256-bit symmetric key length.
  static constexpr size_t kNonceBytes = 24;  ///< 192-bit extended nonce length.
  static constexpr size_t kTagBytes = 16;    ///< 128-bit Poly1305 authentication tag length.

  /**
   * @brief Generates a fresh 24-byte cryptographically random nonce via libsodium's CSPRNG.
   * @return 24-byte random nonce safe for stateless per-message encryption.
   * @throws std::runtime_error If libsodium fails to initialize.
   */
  static std::array<uint8_t, kNonceBytes> generate_nonce();

  /**
   * @brief Encrypts and authenticates @p plaintext with @p aad under @p key and @p nonce.
   * @param key 32-byte symmetric key (`kKeyBytes`).
   * @param nonce 24-byte unique nonce (`kNonceBytes`).
   * @param plaintext Plaintext bytes to encrypt (may be empty).
   * @param aad Additional authenticated data bound to the tag but not encrypted (may be empty).
   * @return `ciphertext || tag(16B)` on success, or `std::nullopt` on invalid key/nonce length
   *         or libsodium error.
   */
  static std::optional<std::vector<uint8_t>> encrypt(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce,
      std::span<const uint8_t> plaintext,
      std::span<const uint8_t> aad);

  /**
   * @brief Verifies the 16-byte Poly1305 tag and decrypts @p ciphertext_with_tag.
   *
   * On authentication failure, any partial plaintext buffer is wiped before returning
   * `std::nullopt`.
   *
   * @param key 32-byte symmetric key (`kKeyBytes`).
   * @param nonce 24-byte nonce (`kNonceBytes`) used during encryption.
   * @param ciphertext_with_tag Concatenated `ciphertext || tag(16B)` (must be at least 16 bytes).
   * @param aad Additional authenticated data that must match encryption byte-for-byte.
   * @return Decrypted plaintext in a self-wiping SecureByteBuffer, or `std::nullopt` on failure.
   */
  static std::optional<SecureByteBuffer> decrypt(
      std::span<const uint8_t> key,
      std::span<const uint8_t> nonce,
      std::span<const uint8_t> ciphertext_with_tag,
      std::span<const uint8_t> aad);
};

/**
 * @brief Stateless, thread-safe AES-256-GCM AEAD wrapper (OpenSSL 3.x EVP).
 *
 * Used specifically for wrapping Track A data encryption keys (DEKs) under keys derived from
 * the offline Tenant Audit Public Key (`TAK_pub`). Each invocation allocates an isolated
 * `EVP_CIPHER_CTX` so concurrent calls are safe across threads.
 */
class Aes256GcmCipher {
 public:
  static constexpr size_t kKeyBytes = 32;  ///< 256-bit AES key length.
  static constexpr size_t kIvBytes = 12;   ///< 96-bit GCM initialization vector length.
  static constexpr size_t kTagBytes = 16;  ///< 128-bit GCM authentication tag length.

  /**
   * @brief Generates a fresh 12-byte cryptographically random IV via libsodium's CSPRNG.
   * @note Because GCM IVs are 96 bits, callers must pair each IV with an ephemeral or
   *       strictly unique per-operation key (as in DualKeyEnvelope's ephemeral X25519 wrap).
   * @return 12-byte random IV.
   */
  static std::array<uint8_t, kIvBytes> generate_iv();

  /**
   * @brief Encrypts and authenticates @p plaintext with @p aad using AES-256-GCM.
   * @param key 32-byte AES-256 key (`kKeyBytes`).
   * @param iv 12-byte GCM IV (`kIvBytes`).
   * @param plaintext Plaintext bytes to encrypt (length must fit in `int`).
   * @param aad Additional authenticated data (length must fit in `int`).
   * @return `ciphertext || tag(16B)` on success, or `std::nullopt` on invalid parameters or
   *         OpenSSL EVP error.
   */
  static std::optional<std::vector<uint8_t>> encrypt(
      std::span<const uint8_t> key,
      std::span<const uint8_t> iv,
      std::span<const uint8_t> plaintext,
      std::span<const uint8_t> aad);

  /**
   * @brief Verifies the 16-byte GCM authentication tag and decrypts @p ciphertext_with_tag.
   *
   * Security invariant: On tag mismatch (`EVP_DecryptFinal_ex != 1`), the candidate plaintext
   * buffer is immediately zeroized before returning `std::nullopt`.
   *
   * @param key 32-byte AES-256 key (`kKeyBytes`).
   * @param iv 12-byte GCM IV (`kIvBytes`) used during encryption.
   * @param ciphertext_with_tag Concatenated `ciphertext || tag(16B)` (must be at least 16 bytes).
   * @param aad Additional authenticated data that must match encryption byte-for-byte.
   * @return Decrypted plaintext in a self-wiping SecureByteBuffer, or `std::nullopt` on failure.
   */
  static std::optional<SecureByteBuffer> decrypt(
      std::span<const uint8_t> key,
      std::span<const uint8_t> iv,
      std::span<const uint8_t> ciphertext_with_tag,
      std::span<const uint8_t> aad);
};

}  // namespace teleneko::shared::crypto

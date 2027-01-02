/**
 * @file x25519_key_exchange.hpp
 * @brief X25519 Diffie-Hellman key agreement, RFC 5869 HKDF-SHA256, and SHA-256 digest helpers.
 *
 * Combines libsodium's Curve25519 scalar multiplication (`crypto_box_keypair` / `crypto_scalarmult`)
 * with OpenSSL 3.x `EVP_KDF` (HKDF-SHA256) and `EVP_Digest` (SHA-256). Used across Track A
 * audit/epoch DEK wrapping, Track B ephemeral handshakes, Merkle trees, and CAS media hashing.
 *
 * @note Thread-safety: All free functions and `X25519KeyPair` factory methods are stateless and
 *       safe for concurrent calls across threads.
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::shared::crypto {

/**
 * @brief Curve25519 (X25519) key agreement pair backed by libsodium.
 *
 * The 32-byte private scalar is stored in a SecureByteBuffer for automatic zeroization.
 */
struct X25519KeyPair {
  static constexpr size_t kKeyBytes = 32;  ///< 32-byte X25519 public/secret key length.

  std::array<uint8_t, kKeyBytes> public_key{}; ///< 32-byte X25519 public key.
  SecureByteBuffer secret_key;                 ///< Self-wiping 32-byte X25519 secret scalar.

  /**
   * @brief Generates a fresh random X25519 key pair using libsodium's CSPRNG.
   * @return Newly generated X25519KeyPair.
   * @throws std::runtime_error If libsodium fails to initialize.
   */
  static X25519KeyPair generate();

  /**
   * @brief Derives an X25519KeyPair deterministically from a 32-byte secret scalar.
   *
   * Computes `public_key = crypto_scalarmult_base(secret_key)` via libsodium.
   *
   * @param secret_key 32-byte X25519 private scalar (`kKeyBytes`).
   * @return Reconstructed X25519KeyPair, or `std::nullopt` if @p secret_key length is invalid.
   */
  static std::optional<X25519KeyPair> from_secret_key(std::span<const uint8_t> secret_key);
};

/**
 * @brief Computes a 32-byte X25519 Diffie-Hellman shared secret.
 *
 * Security invariant: Relies on libsodium's `crypto_scalarmult`, which rejects low-order
 * peer public keys that produce an all-zero shared point; on failure, the output buffer is
 * wiped and `std::nullopt` is returned. Callers should pass the raw shared secret through
 * hkdf_sha256() before using it as a symmetric key.
 *
 * @param own_secret_key Local 32-byte X25519 secret key.
 * @param peer_public_key Remote peer's 32-byte X25519 public key.
 * @return 32-byte shared secret in a SecureByteBuffer, or `std::nullopt` on invalid key length
 *         or low-order public key.
 */
std::optional<SecureByteBuffer> x25519_shared_secret(
    const SecureByteBuffer& own_secret_key,
    std::span<const uint8_t> peer_public_key);

/**
 * @brief Derives keying material using RFC 5869 HKDF-SHA256 via OpenSSL 3.x `EVP_KDF`.
 * @param ikm Input keying material (e.g., X25519 shared secret or ratchet chain key).
 * @param salt Optional non-secret salt value (may be empty, per RFC 5869).
 * @param info Optional context and application-specific domain separation info (may be empty).
 * @param output_len Desired derived key length in bytes (must be in `[1, 255 * 32]`).
 * @return Derived key bytes in a SecureByteBuffer, or `std::nullopt` on invalid length or KDF failure.
 */
std::optional<SecureByteBuffer> hkdf_sha256(
    std::span<const uint8_t> ikm,
    std::span<const uint8_t> salt,
    std::span<const uint8_t> info,
    size_t output_len);

/**
 * @brief Computes a raw 32-byte SHA-256 digest over @p data using OpenSSL 3.x `EVP_Digest`.
 * @param data Input bytes to hash (may be empty).
 * @return 32-byte SHA-256 digest.
 * @throws std::runtime_error If OpenSSL `EVP_Digest` fails.
 */
std::array<uint8_t, 32> sha256_digest(std::span<const uint8_t> data);

/**
 * @brief Computes a canonical 64-character lowercase hexadecimal SHA-256 digest over @p data.
 * @param data Input bytes to hash (may be empty).
 * @return 64-character lowercase hex string (`[0-9a-f]{64}`).
 * @throws std::runtime_error If OpenSSL `EVP_Digest` fails.
 */
std::string sha256_hex(std::span<const uint8_t> data);

/**
 * @brief Derives a 32-byte Track B initial Double Ratchet root key bound to the complete
 *        handshake transcript (both ephemeral X25519 public keys and both device endpoints).
 *
 * Uses `initiator_ephemeral_pub(32) || peer_ephemeral_pub(32)` as the 64-byte HKDF-SHA256 salt
 * and `Canonical("teleneko.v2.track_b.root", session_id, initiator_user_id, initiator_device_id,
 * peer_user_id, peer_device_id)` as the HKDF info to guarantee contributory key agreement and
 * prevent unknown-key-share (UKS) or cross-session substitution attacks.
 *
 * @param shared_dh_secret        32-byte raw X25519 shared secret from the handshake.
 * @param session_id              Track B session identifier (`s_<uuidv7>`).
 * @param initiator_user_id       Initiating registered user (`u_<uuidv7>`).
 * @param initiator_device_id     Initiating enrolled device (`d_<uuidv7>`).
 * @param initiator_ephemeral_pub Initiator's 32-byte ephemeral X25519 public key.
 * @param peer_user_id            Responding registered user (`u_<uuidv7>`).
 * @param peer_device_id          Responding enrolled device (`d_<uuidv7>`).
 * @param peer_ephemeral_pub      Responder's 32-byte ephemeral X25519 public key.
 * @return 32-byte initial root key in a SecureByteBuffer, or `std::nullopt` on invalid sizes or KDF failure.
 */
std::optional<SecureByteBuffer> derive_track_b_transcript_root_key(
    std::span<const uint8_t> shared_dh_secret,
    std::string_view session_id,
    std::string_view initiator_user_id,
    std::string_view initiator_device_id,
    std::span<const uint8_t> initiator_ephemeral_pub,
    std::string_view peer_user_id,
    std::string_view peer_device_id,
    std::span<const uint8_t> peer_ephemeral_pub);

}  // namespace teleneko::shared::crypto

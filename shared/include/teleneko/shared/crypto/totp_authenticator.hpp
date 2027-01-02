/**
 * @file totp_authenticator.hpp
 * @brief RFC 6238 TOTP two-factor authentication, replay-protected verification, and Argon2id hashing.
 *
 * Implements 6-digit HMAC-SHA1 TOTP with a 30-second default time step, strict monotonic
 * `last_accepted_step` replay protection within the clock-skew window, Crockford-like
 * single-use recovery code generation, and libsodium Argon2id hashing for passwords and
 * recovery codes.
 */

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::shared::crypto {

/**
 * @brief Stateless, thread-safe RFC 6238 TOTP and Argon2id credential helper.
 */
class TotpAuthenticator {
 public:
  static constexpr uint32_t kDefaultPeriodSec = 30;     ///< Default TOTP step duration (30s).
  static constexpr uint32_t kDefaultDigits = 6;         ///< Default 6-digit decimal OTP length.
  static constexpr size_t kDefaultSecretBytes = 20;     ///< Default 160-bit TOTP shared secret size.
  static constexpr size_t kTotpKekBytes = 32;           ///< 256-bit server KEK for encrypting TOTP secrets at rest.

  /**
   * @brief Generates a fresh cryptographically random TOTP shared secret.
   * @param num_bytes Secret length in bytes (defaults to 20 bytes / 160 bits per RFC 4226/6238).
   * @return Self-wiping SecureByteBuffer containing the random secret.
   */
  static SecureByteBuffer generate_secret(size_t num_bytes = kDefaultSecretBytes);

  /**
   * @brief Computes the 6-digit RFC 6238 TOTP code for @p secret at @p unix_sec.
   * @param secret Raw TOTP shared secret bytes (must be non-empty).
   * @param unix_sec Non-negative Unix epoch timestamp in seconds.
   * @param period_sec Time-step duration in seconds (must be > 0; default 30).
   * @return Zero-padded 6-digit ASCII code on success, or `std::nullopt` on invalid input.
   */
  static std::optional<std::string> generate_code(
      std::span<const uint8_t> secret,
      int64_t unix_sec,
      uint32_t period_sec = kDefaultPeriodSec);

  /**
   * @brief Verifies a 6-digit TOTP code with clock-skew tolerance and strict replay protection.
   *
   * Evaluates time steps in `[current_step - allowed_skew_steps, current_step + allowed_skew_steps]`
   * using constant-time comparison (`sodium_memcmp`). Any candidate step `<= last_accepted_step`
   * is skipped so a previously accepted code cannot be replayed within the skew window.
   *
   * @param secret Raw TOTP shared secret bytes.
   * @param code Candidate 6-digit ASCII TOTP code supplied by the user.
   * @param unix_sec Current Unix epoch timestamp in seconds.
   * @param last_accepted_step Most recent accepted time step persisted for this account (use `-1` if none).
   * @param allowed_skew_steps Permitted clock skew in steps in each direction (default `1` = +/- 30s).
   * @param period_sec Time-step duration in seconds (default `30`).
   * @return The matched `candidate_step` on success (caller MUST persist as new `totp_last_step`),
   *         or `std::nullopt` if verification fails.
   */
  static std::optional<int64_t> verify_code(
      std::span<const uint8_t> secret,
      std::string_view code,
      int64_t unix_sec,
      int64_t last_accepted_step,
      int64_t allowed_skew_steps = 1,
      uint32_t period_sec = kDefaultPeriodSec);

  /**
   * @brief Hashes a password or TOTP recovery code with Argon2id (`crypto_pwhash_str`).
   *
   * Uses libsodium's `OPSLIMIT_INTERACTIVE` and `MEMLIMIT_INTERACTIVE` parameters and embeds
   * a fresh random salt in the returned PHC-formatted string.
   *
   * @param plaintext Secret password or recovery code string.
   * @return Encoded Argon2id hash string, or `std::nullopt` on memory/hashing failure.
   */
  static std::optional<std::string> hash_secret_argon2id(std::string_view plaintext);

  /**
   * @brief Verifies @p plaintext against a PHC-encoded Argon2id hash string.
   * @param encoded_hash Encoded hash produced by hash_secret_argon2id().
   * @param plaintext Candidate plaintext password or recovery code.
   * @return `true` if @p plaintext matches @p encoded_hash, `false` otherwise.
   */
  static bool verify_secret_argon2id(std::string_view encoded_hash,
                                     std::string_view plaintext) noexcept;

  /**
   * @brief Generates high-entropy single-use TOTP recovery codes in `"XXXX-XXXX"` format.
   *
   * Uses a 30-character Crockford-like unambiguous alphabet (excluding `0/O/1/I/L`) sampled
   * uniformly via `randombytes_uniform()` to avoid modulo bias.
   *
   * @param count Number of recovery codes to generate (default 8).
   * @return Vector of formatted recovery code strings.
   */
  static std::vector<std::string> generate_recovery_codes(size_t count = 8);

  /**
   * @brief Encrypts a raw TOTP shared secret at rest using XChaCha20-Poly1305 under @p kek.
   *
   * Output envelope format: `"TKT1" (4B magic) || nonce (24B) || ciphertext+tag`.
   * The AEAD associated data binds the envelope to `"teleneko.v1.totp_kek|" + user_id`
   * so an encrypted secret cannot be transplanted across user accounts.
   *
   * @param raw_secret Raw TOTP shared secret bytes (must be non-empty).
   * @param kek        32-byte server Key Encryption Key (`kTotpKekBytes`).
   * @param user_id    Canonical user ID (`u_<uuidv7>`) bound into AAD.
   * @return Encrypted envelope bytes on success, or `std::nullopt` on invalid inputs.
   */
  static std::optional<std::vector<uint8_t>> encrypt_totp_secret(
      std::span<const uint8_t> raw_secret,
      std::span<const uint8_t> kek,
      std::string_view user_id);

  /**
   * @brief Decrypts an at-rest encrypted TOTP secret envelope produced by encrypt_totp_secret().
   *
   * @param stored_blob Encrypted `"TKT1"` envelope bytes loaded from `users.totp_secret_enc`.
   * @param kek         32-byte server Key Encryption Key (`kTotpKekBytes`).
   * @param user_id     Canonical user ID (`u_<uuidv7>`) expected in AAD.
   * @return Self-wiping SecureByteBuffer holding the raw TOTP secret, or `std::nullopt`
   *         if the magic header, KEK, user_id AAD, or Poly1305 tag fails verification.
   */
  static std::optional<SecureByteBuffer> decrypt_totp_secret(
      std::span<const uint8_t> stored_blob,
      std::span<const uint8_t> kek,
      std::string_view user_id);

  /**
   * @brief Returns `true` if @p stored_blob carries the `"TKT1"` encrypted TOTP envelope header.
   * @param stored_blob Raw bytes loaded from `users.totp_secret_enc`.
   * @return `true` if `stored_blob` begins with `"TKT1"` and meets the minimum envelope size.
   */
  static bool is_encrypted_totp_secret(std::span<const uint8_t> stored_blob) noexcept;

  /**
   * @brief Encodes raw bytes as uppercase unpadded RFC 4648 Base32 (standard TOTP seed format).
   * @param data Raw secret bytes to encode.
   * @return Uppercase unpadded Base32 ASCII string.
   */
  static std::string base32_encode(std::span<const uint8_t> data);

  /**
   * @brief Decodes an RFC 4648 Base32 string (case-insensitive, optional `=` padding/spaces)
   *        into a self-wiping SecureByteBuffer.
   * @param encoded Base32-encoded TOTP secret string.
   * @return Decoded secret bytes in a SecureByteBuffer, or `std::nullopt` on invalid characters.
   */
  static std::optional<SecureByteBuffer> base32_decode(std::string_view encoded);

  /**
   * @brief Builds a standard `otpauth://totp/...` provisioning URI for authenticator apps.
   * @param issuer       Service/tenant issuer label (URL-encoded in label and query).
   * @param account_name User account label (URL-encoded in label).
   * @param secret       Raw TOTP shared secret bytes encoded as Base32 in the `secret=` query parameter.
   * @param digits       OTP digit count (default `kDefaultDigits` = 6).
   * @param period_sec   Time-step interval in seconds (default `kDefaultPeriodSec` = 30).
   * @return Standard RFC-compatible `otpauth://totp/` URI string.
   */
  static std::string build_otpauth_uri(std::string_view issuer,
                                       std::string_view account_name,
                                       std::span<const uint8_t> secret,
                                       uint32_t digits = kDefaultDigits,
                                       uint32_t period_sec = kDefaultPeriodSec);
};

}  // namespace teleneko::shared::crypto

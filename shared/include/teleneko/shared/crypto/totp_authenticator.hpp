#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::shared::crypto {

// RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30-second step) + Argon2id password/recovery hashing.
class TotpAuthenticator {
 public:
  static constexpr uint32_t kDefaultPeriodSec = 30;
  static constexpr uint32_t kDefaultDigits = 6;
  static constexpr size_t kDefaultSecretBytes = 20;

  // Generates a random 160-bit TOTP secret.
  static SecureByteBuffer generate_secret(size_t num_bytes = kDefaultSecretBytes);

  // Computes 6-digit TOTP code for a given Unix timestamp in seconds.
  static std::optional<std::string> generate_code(
      std::span<const uint8_t> secret,
      int64_t unix_sec,
      uint32_t period_sec = kDefaultPeriodSec);

  // Verifies code within +/- allowed_skew_steps (default +/- 1 step = +/- 30s).
  // Rejects any step <= last_accepted_step to prevent replay within the skew window.
  // On success, returns the accepted time step so caller can persist totp_last_step.
  static std::optional<int64_t> verify_code(
      std::span<const uint8_t> secret,
      std::string_view code,
      int64_t unix_sec,
      int64_t last_accepted_step,
      int64_t allowed_skew_steps = 1,
      uint32_t period_sec = kDefaultPeriodSec);

  // Argon2id password / TOTP recovery code hashing (libsodium crypto_pwhash_str).
  static std::optional<std::string> hash_secret_argon2id(std::string_view plaintext);
  static bool verify_secret_argon2id(std::string_view encoded_hash,
                                     std::string_view plaintext) noexcept;

  // Generates high-entropy single-use TOTP recovery codes in XXXX-XXXX format.
  static std::vector<std::string> generate_recovery_codes(size_t count = 8);
};

}  // namespace teleneko::shared::crypto

/**
 * @file totp_authenticator.cpp
 * @brief Implementation of RFC 6238/4226 TOTP generation/verification and Argon2id hashing.
 */

#include "teleneko/shared/crypto/totp_authenticator.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <sodium.h>

#include <array>
#include <cstdio>
#include <stdexcept>

namespace teleneko::shared::crypto {

namespace {

/**
 * @brief Thread-safe one-time initialization of libsodium.
 */
void ensure_sodium() {
  static const bool kReady = []() {
    if (sodium_init() < 0) {
      throw std::runtime_error("libsodium initialization failed");
    }
    return true;
  }();
  (void)kReady;
}

/**
 * @brief Computes a 6-digit RFC 4226 HOTP code using HMAC-SHA1 and dynamic truncation.
 */
std::optional<std::string> hotp_sha1_6digit(std::span<const uint8_t> secret, uint64_t counter) {
  if (secret.empty()) {
    return std::nullopt;
  }

  // Encode the 64-bit moving factor counter in big-endian byte order per RFC 4226 Section 5.1.
  std::array<uint8_t, 8> counter_be{};
  for (int i = 7; i >= 0; --i) {
    counter_be[static_cast<size_t>(i)] = static_cast<uint8_t>(counter & 0xFFU);
    counter >>= 8U;
  }

  std::array<uint8_t, EVP_MAX_MD_SIZE> digest{};
  unsigned int digest_len = 0;
  if (HMAC(EVP_sha1(),
           secret.data(),
           static_cast<int>(secret.size()),
           counter_be.data(),
           counter_be.size(),
           digest.data(),
           &digest_len) == nullptr ||
      digest_len < 20) {
    return std::nullopt;
  }

  // RFC 4226 Section 5.3 dynamic truncation: low nibble of byte 19 selects a 4-byte window,
  // masked to 31 bits to avoid signedness ambiguity before reducing modulo 10^6.
  const size_t offset = static_cast<size_t>(digest[19] & 0x0FU);
  const uint32_t binary = ((static_cast<uint32_t>(digest[offset]) & 0x7FU) << 24U) |
                          ((static_cast<uint32_t>(digest[offset + 1]) & 0xFFU) << 16U) |
                          ((static_cast<uint32_t>(digest[offset + 2]) & 0xFFU) << 8U) |
                          (static_cast<uint32_t>(digest[offset + 3]) & 0xFFU);

  const uint32_t otp = binary % 1000000U;
  char buf[7];
  std::snprintf(buf, sizeof(buf), "%06u", otp);
  // Zeroize the intermediate HMAC digest before returning.
  wipe_memory(digest.data(), digest.size());
  return std::string(buf, 6);
}

}  // namespace

SecureByteBuffer TotpAuthenticator::generate_secret(size_t num_bytes) {
  return SecureByteBuffer::random(num_bytes);
}

std::optional<std::string> TotpAuthenticator::generate_code(
    std::span<const uint8_t> secret,
    int64_t unix_sec,
    uint32_t period_sec) {
  if (unix_sec < 0 || period_sec == 0) {
    return std::nullopt;
  }
  const uint64_t step = static_cast<uint64_t>(unix_sec) / static_cast<uint64_t>(period_sec);
  return hotp_sha1_6digit(secret, step);
}

std::optional<int64_t> TotpAuthenticator::verify_code(
    std::span<const uint8_t> secret,
    std::string_view code,
    int64_t unix_sec,
    int64_t last_accepted_step,
    int64_t allowed_skew_steps,
    uint32_t period_sec) {
  ensure_sodium();
  if (code.size() != kDefaultDigits || unix_sec < 0 || period_sec == 0 || allowed_skew_steps < 0) {
    return std::nullopt;
  }

  const int64_t current_step = unix_sec / static_cast<int64_t>(period_sec);
  for (int64_t delta = -allowed_skew_steps; delta <= allowed_skew_steps; ++delta) {
    const int64_t candidate_step = current_step + delta;
    if (candidate_step < 0 || candidate_step <= last_accepted_step) {
      continue;
    }
    const auto expected = hotp_sha1_6digit(secret, static_cast<uint64_t>(candidate_step));
    if (expected.has_value() &&
        sodium_memcmp(expected->data(), code.data(), kDefaultDigits) == 0) {
      return candidate_step;
    }
  }
  return std::nullopt;
}

std::optional<std::string> TotpAuthenticator::hash_secret_argon2id(std::string_view plaintext) {
  ensure_sodium();
  std::array<char, crypto_pwhash_STRBYTES> out{};
  if (crypto_pwhash_str(out.data(),
                        plaintext.data(),
                        plaintext.size(),
                        crypto_pwhash_OPSLIMIT_INTERACTIVE,
                        crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
    return std::nullopt;
  }
  return std::string(out.data());
}

bool TotpAuthenticator::verify_secret_argon2id(std::string_view encoded_hash,
                                               std::string_view plaintext) noexcept {
  if (encoded_hash.empty()) {
    return false;
  }
  const std::string null_terminated(encoded_hash);
  return crypto_pwhash_str_verify(null_terminated.c_str(), plaintext.data(), plaintext.size()) == 0;
}

std::vector<std::string> TotpAuthenticator::generate_recovery_codes(size_t count) {
  ensure_sodium();
  // Unambiguous Crockford-like 32-char alphabet (excludes 0/O/1/I/L).
  static constexpr char kAlphabet[] = "ABCDEFGHJKMNPQRSTVWXYZ23456789";
  static constexpr uint32_t kAlphabetLen = sizeof(kAlphabet) - 1;

  std::vector<std::string> codes;
  codes.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    std::string code;
    code.reserve(9);
    for (int c = 0; c < 8; ++c) {
      if (c == 4) {
        code.push_back('-');
      }
      code.push_back(kAlphabet[randombytes_uniform(kAlphabetLen)]);
    }
    codes.push_back(std::move(code));
  }
  return codes;
}

}  // namespace teleneko::shared::crypto

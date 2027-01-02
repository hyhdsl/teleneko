/**
 * @file totp_authenticator.cpp
 * @brief Implementation of RFC 6238/4226 TOTP generation/verification and Argon2id hashing.
 *
 * Security & zeroization invariants:
 * - TOTP verification evaluates `[current_step - skew, current_step + skew]`, skips any
 *   step `<= last_accepted_step` (strict anti-replay watermark), and compares digits in
 *   constant time via `sodium_memcmp()`.
 * - At-rest TOTP seeds are sealed in `"TKT1"(4) || nonce(24) || XChaCha20-Poly1305(secret)`
 *   with AAD `"teleneko.v1.totp_kek|" + user_id` to prevent cross-account blob swapping.
 * - Intermediate HMAC-SHA1 digests and Base32 decode scratch buffers are explicitly scrubbed
 *   with `wipe_memory()` before returning.
 * - Recovery codes sample uniformly via `randombytes_uniform()` to eliminate modulo bias.
 */

#include "teleneko/shared/crypto/totp_authenticator.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <sodium.h>

#include <array>
#include <cstdio>
#include <stdexcept>

#include "teleneko/shared/crypto/aead_cipher.hpp"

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
    // Enforce strictly monotonic acceptance: reject negative steps or already-consumed steps.
    if (candidate_step < 0 || candidate_step <= last_accepted_step) {
      continue;
    }
    const auto expected = hotp_sha1_6digit(secret, static_cast<uint64_t>(candidate_step));
    // Constant-time comparison prevents timing side channels on 6-digit OTP verification.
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

namespace {

/// 4-byte wire magic identifying an encrypted at-rest TOTP seed blob ("TKT1").
constexpr std::array<uint8_t, 4> kTotpEncMagic = {'T', 'K', 'T', '1'};

/// Builds AEAD AAD binding an encrypted TOTP secret strictly to its owning `u_<uuidv7>`.
std::vector<uint8_t> make_totp_kek_aad(std::string_view user_id) {
  static constexpr std::string_view kPrefix = "teleneko.v1.totp_kek|";
  std::vector<uint8_t> aad;
  aad.reserve(kPrefix.size() + user_id.size());
  aad.insert(aad.end(), kPrefix.begin(), kPrefix.end());
  aad.insert(aad.end(), user_id.begin(), user_id.end());
  return aad;
}

}  // namespace

bool TotpAuthenticator::is_encrypted_totp_secret(
    std::span<const uint8_t> stored_blob) noexcept {
  constexpr size_t kMinLen =
      kTotpEncMagic.size() + XChaCha20Poly1305Cipher::kNonceBytes + XChaCha20Poly1305Cipher::kTagBytes + 1;
  return stored_blob.size() >= kMinLen &&
         stored_blob[0] == kTotpEncMagic[0] &&
         stored_blob[1] == kTotpEncMagic[1] &&
         stored_blob[2] == kTotpEncMagic[2] &&
         stored_blob[3] == kTotpEncMagic[3];
}

std::optional<std::vector<uint8_t>> TotpAuthenticator::encrypt_totp_secret(
    std::span<const uint8_t> raw_secret,
    std::span<const uint8_t> kek,
    std::string_view user_id) {
  if (raw_secret.empty() || kek.size() != kTotpKekBytes || user_id.empty()) {
    return std::nullopt;
  }
  const auto nonce = XChaCha20Poly1305Cipher::generate_nonce();
  const auto aad = make_totp_kek_aad(user_id);
  const auto ct = XChaCha20Poly1305Cipher::encrypt(kek, nonce, raw_secret, aad);
  if (!ct.has_value()) {
    return std::nullopt;
  }

  std::vector<uint8_t> out;
  out.reserve(kTotpEncMagic.size() + nonce.size() + ct->size());
  out.insert(out.end(), kTotpEncMagic.begin(), kTotpEncMagic.end());
  out.insert(out.end(), nonce.begin(), nonce.end());
  out.insert(out.end(), ct->begin(), ct->end());
  return out;
}

std::optional<SecureByteBuffer> TotpAuthenticator::decrypt_totp_secret(
    std::span<const uint8_t> stored_blob,
    std::span<const uint8_t> kek,
    std::string_view user_id) {
  if (kek.size() != kTotpKekBytes || user_id.empty() || !is_encrypted_totp_secret(stored_blob)) {
    return std::nullopt;
  }
  const size_t nonce_off = kTotpEncMagic.size();
  const size_t ct_off = nonce_off + XChaCha20Poly1305Cipher::kNonceBytes;
  const auto nonce = stored_blob.subspan(nonce_off, XChaCha20Poly1305Cipher::kNonceBytes);
  const auto ct = stored_blob.subspan(ct_off);
  const auto aad = make_totp_kek_aad(user_id);
  return XChaCha20Poly1305Cipher::decrypt(kek, nonce, ct, aad);
}

std::string TotpAuthenticator::base32_encode(std::span<const uint8_t> data) {
  static constexpr char kBase32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  std::string out;
  out.reserve(((data.size() * 8U) + 4U) / 5U);
  uint32_t buffer = 0;
  int bits_left = 0;
  for (uint8_t byte : data) {
    buffer = (buffer << 8U) | static_cast<uint32_t>(byte);
    bits_left += 8;
    while (bits_left >= 5) {
      bits_left -= 5;
      out.push_back(kBase32[(buffer >> static_cast<uint32_t>(bits_left)) & 0x1FU]);
    }
  }
  if (bits_left > 0) {
    out.push_back(kBase32[(buffer << static_cast<uint32_t>(5 - bits_left)) & 0x1FU]);
  }
  return out;
}

std::optional<SecureByteBuffer> TotpAuthenticator::base32_decode(std::string_view encoded) {
  std::vector<uint8_t> bytes;
  bytes.reserve((encoded.size() * 5U) / 8U + 1U);
  uint32_t buffer = 0;
  int bits_left = 0;
  bool seen_padding = false;
  for (char ch : encoded) {
    if (ch == ' ' || ch == '-' || ch == '\t' || ch == '\r' || ch == '\n') {
      continue;
    }
    if (ch == '=') {
      seen_padding = true;
      continue;
    }
    if (seen_padding) {
      return std::nullopt;
    }
    int val = -1;
    if (ch >= 'A' && ch <= 'Z') {
      val = ch - 'A';
    } else if (ch >= 'a' && ch <= 'z') {
      val = ch - 'a';
    } else if (ch >= '2' && ch <= '7') {
      val = 26 + (ch - '2');
    } else {
      return std::nullopt;
    }
    buffer = (buffer << 5U) | static_cast<uint32_t>(val);
    bits_left += 5;
    if (bits_left >= 8) {
      bits_left -= 8;
      bytes.push_back(static_cast<uint8_t>((buffer >> static_cast<uint32_t>(bits_left)) & 0xFFU));
    }
  }
  if (bytes.empty()) {
    return std::nullopt;
  }
  // Copy decoded secret into a self-wiping SecureByteBuffer and immediately scrub temporary vector.
  SecureByteBuffer out(bytes.size());
  std::copy(bytes.begin(), bytes.end(), out.data());
  wipe_memory(bytes.data(), bytes.size());
  return out;
}

namespace {

/// RFC 3986 percent-encoder for `otpauth://totp/` issuer and account URI components.
std::string percent_encode_uri_component(std::string_view s) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(s.size() * 2U);
  for (char raw : s) {
    const auto c = static_cast<unsigned char>(raw);
    const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
                            c == '~';
    if (unreserved) {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(kHex[(c >> 4U) & 0x0FU]);
      out.push_back(kHex[c & 0x0FU]);
    }
  }
  return out;
}

}  // namespace

std::string TotpAuthenticator::build_otpauth_uri(std::string_view issuer,
                                                 std::string_view account_name,
                                                 std::span<const uint8_t> secret,
                                                 uint32_t digits,
                                                 uint32_t period_sec) {
  const std::string eff_issuer = issuer.empty() ? "Teleneko" : std::string(issuer);
  const std::string enc_issuer = percent_encode_uri_component(eff_issuer);
  const std::string enc_account = percent_encode_uri_component(account_name);
  const std::string b32 = base32_encode(secret);
  return "otpauth://totp/" + enc_issuer + ":" + enc_account +
         "?secret=" + b32 +
         "&issuer=" + enc_issuer +
         "&algorithm=SHA1" +
         "&digits=" + std::to_string(digits) +
         "&period=" + std::to_string(period_sec);
}

}  // namespace teleneko::shared::crypto

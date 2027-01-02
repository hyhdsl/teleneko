/**
 * @file prefixed_uuidv7.cpp
 * @brief Implementation of entity-prefixed RFC 9562 UUIDv7 generation, parsing, and validation.
 *
 * Wire/text layout (exact 38 ASCII bytes): `"<p>_xxxxxxxx-xxxx-7xxx-yxxx-xxxxxxxxxxxx"`,
 * where bytes 0..5 encode a big-endian 48-bit Unix millisecond timestamp, the high nibble
 * of byte 6 is `0x7` (UUIDv7), and the top two bits of byte 8 are `0b10` (RFC 9562 variant).
 * Uses a mutex-guarded monotonic clock clamp plus libsodium CSPRNG (`randombytes_buf`).
 */

#include "teleneko/shared/identity/prefixed_uuidv7.hpp"

#include <sodium.h>

#include <chrono>
#include <mutex>
#include <stdexcept>

namespace teleneko::shared::identity {

namespace {

constexpr char kHexDigits[] = "0123456789abcdef";

/**
 * @brief Lazily initializes libsodium once per process in a thread-safe manner.
 */
void ensure_sodium_initialized() {
  static const bool kReady = []() {
    if (sodium_init() < 0) {
      throw std::runtime_error("libsodium initialization failed");
    }
    return true;
  }();
  (void)kReady;
}

/**
 * @brief Maps a single ASCII prefix character to its EntityPrefix enumerator.
 */
std::optional<EntityPrefix> parse_prefix(char c) noexcept {
  switch (c) {
    case 'u': return EntityPrefix::User;
    case 'g': return EntityPrefix::Guest;
    case 'd': return EntityPrefix::Device;
    case 'c': return EntityPrefix::ChatA;
    case 's': return EntityPrefix::SecretB;
    case 'm': return EntityPrefix::Message;
    case 'r': return EntityPrefix::Recall;
    case 'a': return EntityPrefix::AuditLog;
    case 'k': return EntityPrefix::Checkpoint;
    case 'i': return EntityPrefix::Invite;
    default: return std::nullopt;
  }
}

/**
 * @brief Converts a lowercase hexadecimal character to its 4-bit value, or -1 if invalid.
 *
 * Intentionally rejects uppercase A-F to enforce canonical lowercase wire representation.
 */
int hex_nibble(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  return -1;
}

/**
 * @brief Formats an EntityPrefix and 16 raw UUID bytes into `"<p>_8-4-4-4-12"` (38 chars).
 */
std::string format_prefixed_uuid(EntityPrefix prefix, const std::array<uint8_t, 16>& b) {
  // Format: "<p>_xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" (38 chars)
  std::string out;
  out.reserve(38);
  out.push_back(static_cast<char>(prefix));
  out.push_back('_');
  for (size_t i = 0; i < 16; ++i) {
    if (i == 4 || i == 6 || i == 8 || i == 10) {
      out.push_back('-');
    }
    out.push_back(kHexDigits[(b[i] >> 4U) & 0x0FU]);
    out.push_back(kHexDigits[b[i] & 0x0FU]);
  }
  return out;
}

}  // namespace

PrefixedUuidV7::PrefixedUuidV7(EntityPrefix prefix,
                               std::array<uint8_t, 16> bytes,
                               std::string canonical)
    : prefix_(prefix), bytes_(bytes), canonical_(std::move(canonical)) {}

PrefixedUuidV7 PrefixedUuidV7::generate(EntityPrefix prefix) {
  static std::mutex clock_mutex;
  static int64_t last_ms = 0;

  int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                       .count();
  {
    // Clamp wall-clock regressions so generated UUIDv7 timestamps remain monotonic
    // even across NTP adjustments.
    std::lock_guard<std::mutex> lock(clock_mutex);
    if (now_ms < last_ms) {
      now_ms = last_ms;
    } else {
      last_ms = now_ms;
    }
  }
  return generate_with_timestamp_ms(prefix, now_ms);
}

PrefixedUuidV7 PrefixedUuidV7::generate_with_timestamp_ms(EntityPrefix prefix, int64_t unix_ms) {
  ensure_sodium_initialized();
  if (unix_ms < 0) {
    unix_ms = 0;
  }

  // Fill all 16 bytes with cryptographically secure random bits first, then overlay
  // the 48-bit big-endian timestamp and RFC 9562 version/variant fields.
  std::array<uint8_t, 16> bytes{};
  randombytes_buf(bytes.data(), bytes.size());

  // Exact 48-bit big-endian Unix millisecond timestamp across bytes[0..5].
  const uint64_t ts = static_cast<uint64_t>(unix_ms);
  bytes[0] = static_cast<uint8_t>((ts >> 40U) & 0xFFU);
  bytes[1] = static_cast<uint8_t>((ts >> 32U) & 0xFFU);
  bytes[2] = static_cast<uint8_t>((ts >> 24U) & 0xFFU);
  bytes[3] = static_cast<uint8_t>((ts >> 16U) & 0xFFU);
  bytes[4] = static_cast<uint8_t>((ts >> 8U) & 0xFFU);
  bytes[5] = static_cast<uint8_t>(ts & 0xFFU);

  // RFC 9562 version 7 (0b0111) in top 4 bits of byte 6; lower 4 bits remain random (rand_a).
  bytes[6] = static_cast<uint8_t>((bytes[6] & 0x0FU) | 0x70U);
  // RFC 9562 variant 10xx in top 2 bits of byte 8; lower 6 bits remain random (rand_b).
  bytes[8] = static_cast<uint8_t>((bytes[8] & 0x3FU) | 0x80U);

  std::string canonical = format_prefixed_uuid(prefix, bytes);
  return PrefixedUuidV7(prefix, bytes, std::move(canonical));
}

std::optional<PrefixedUuidV7> PrefixedUuidV7::parse(std::string_view text) {
  // Exact length: 2 ("p_") + 36 (UUID) = 38
  if (text.size() != 38 || text[1] != '_') {
    return std::nullopt;
  }
  const auto prefix = parse_prefix(text[0]);
  if (!prefix.has_value()) {
    return std::nullopt;
  }

  const std::string_view uuid = text.substr(2);
  if (uuid[8] != '-' || uuid[13] != '-' || uuid[18] != '-' || uuid[23] != '-') {
    return std::nullopt;
  }

  std::array<uint8_t, 16> bytes{};
  size_t byte_idx = 0;
  for (size_t i = 0; i < uuid.size();) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      ++i;
      continue;
    }
    const int hi = hex_nibble(uuid[i]);
    const int lo = hex_nibble(uuid[i + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    bytes[byte_idx++] = static_cast<uint8_t>((hi << 4) | lo);
    i += 2;
  }

  // Verify UUIDv7 version nibble == 7 and RFC 4122/9562 variant == 10xx
  if ((bytes[6] >> 4U) != 0x07U) {
    return std::nullopt;
  }
  if ((bytes[8] & 0xC0U) != 0x80U) {
    return std::nullopt;
  }

  return PrefixedUuidV7(*prefix, bytes, std::string(text));
}

std::optional<PrefixedUuidV7> PrefixedUuidV7::parse_expecting(std::string_view text,
                                                              EntityPrefix expected_prefix) {
  auto parsed = parse(text);
  if (!parsed.has_value() || parsed->prefix() != expected_prefix) {
    return std::nullopt;
  }
  return parsed;
}

bool PrefixedUuidV7::is_valid(std::string_view text) noexcept {
  return parse(text).has_value();
}

int64_t PrefixedUuidV7::timestamp_ms() const noexcept {
  // Reassemble the 48-bit big-endian millisecond epoch timestamp from bytes[0..5].
  uint64_t ts = 0;
  for (size_t i = 0; i < 6; ++i) {
    ts = (ts << 8U) | bytes_[i];
  }
  return static_cast<int64_t>(ts);
}

}  // namespace teleneko::shared::identity

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace teleneko::shared::identity {

// Strict single-character entity prefix for regex-level track & principal isolation.
enum class EntityPrefix : char {
  User = 'u',        // Registered user (Track A & Track B)
  Guest = 'g',       // Unregistered guest (Track A ONLY)
  Device = 'd',      // Client device (Track A & Track B)
  ChatA = 'c',       // Track A persistent chat/group/channel
  SecretB = 's',     // Track B 1:1 online RAM-only session
  Message = 'm',     // Track A message
  Recall = 'r',      // Track A recall event
  AuditLog = 'a',    // Track A tamper-evident audit log entry
  Checkpoint = 'k',  // Track A Merkle checkpoint
};

// RFC 9562 UUIDv7 identifier with mandatory entity prefix (e.g. "c_018f...").
// Thread-safety: generate() uses a mutex-protected monotonic clock + libsodium CSPRNG.
class PrefixedUuidV7 {
 public:
  // Generates a new monotonic RFC 9562 UUIDv7 with the given entity prefix.
  static PrefixedUuidV7 generate(EntityPrefix prefix);

  // Generates a deterministic-timestamp UUIDv7 (primarily for testing).
  static PrefixedUuidV7 generate_with_timestamp_ms(EntityPrefix prefix, int64_t unix_ms);

  // Parses and strictly validates "<prefix>_<lowercase-uuidv7>" format.
  static std::optional<PrefixedUuidV7> parse(std::string_view text);

  // Parses and additionally requires the exact expected EntityPrefix.
  static std::optional<PrefixedUuidV7> parse_expecting(std::string_view text,
                                                       EntityPrefix expected_prefix);

  // Fast regex-equivalent structural validation without heap allocation.
  static bool is_valid(std::string_view text) noexcept;

  EntityPrefix prefix() const noexcept { return prefix_; }
  const std::string& str() const noexcept { return canonical_; }
  const std::array<uint8_t, 16>& raw_bytes() const noexcept { return bytes_; }

  // Extracts the 48-bit big-endian Unix epoch millisecond timestamp embedded in UUIDv7.
  int64_t timestamp_ms() const noexcept;

  bool is_track_a_chat() const noexcept { return prefix_ == EntityPrefix::ChatA; }
  bool is_track_b_session() const noexcept { return prefix_ == EntityPrefix::SecretB; }
  bool is_guest() const noexcept { return prefix_ == EntityPrefix::Guest; }
  bool is_registered_user() const noexcept { return prefix_ == EntityPrefix::User; }

  bool operator==(const PrefixedUuidV7& other) const noexcept = default;

 private:
  PrefixedUuidV7(EntityPrefix prefix, std::array<uint8_t, 16> bytes, std::string canonical);

  EntityPrefix prefix_;
  std::array<uint8_t, 16> bytes_;
  std::string canonical_;
};

}  // namespace teleneko::shared::identity

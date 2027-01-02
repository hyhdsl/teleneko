/**
 * @file prefixed_uuidv7.hpp
 * @brief Entity-prefixed RFC 9562 UUIDv7 identifiers for strict track and principal isolation.
 *
 * Every primary identifier in Teleneko carries a mandatory single-character prefix followed
 * by an underscore and a lowercase canonical UUIDv7 (`"<p>_xxxxxxxx-xxxx-7xxx-yxxx-xxxxxxxxxxxx"`).
 * This encoding enforces compile-time and runtime domain separation between Track A persistent
 * entities, Track B ephemeral sessions, registered users, and restricted guest principals.
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace teleneko::shared::identity {

/**
 * @brief Single-character domain prefix enforcing track and principal isolation.
 *
 * Security invariant: Track A chats (`ChatA`, `'c'`) and Track B ephemeral secret sessions
 * (`SecretB`, `'s'`) occupy disjoint identifier namespaces, and guest principals (`Guest`, `'g'`)
 * are structurally distinguishable from registered users (`User`, `'u'`).
 */
enum class EntityPrefix : char {
  User = 'u',        ///< Registered user (permitted on Track A & Track B).
  Guest = 'g',       ///< Unregistered guest principal (strictly Track A ONLY).
  Device = 'd',      ///< Client device identity (Track A & Track B).
  ChatA = 'c',       ///< Track A persistent chat, group, or channel.
  SecretB = 's',     ///< Track B 1:1 online RAM-only ephemeral secret session.
  Message = 'm',     ///< Track A persisted message.
  Recall = 'r',      ///< Track A message recall event.
  AuditLog = 'a',    ///< Track A tamper-evident audit log entry.
  Checkpoint = 'k',  ///< Track A Merkle hash-tree checkpoint.
  Invite = 'i',      ///< Tenant-scoped user registration invite token metadata.
};

/**
 * @brief Immutable RFC 9562 UUIDv7 identifier with a mandatory EntityPrefix.
 *
 * Wire / text format: 38 ASCII characters `"<prefix>_<lowercase-hyphenated-uuidv7>"`,
 * where bytes 0..5 encode a 48-bit big-endian Unix epoch timestamp in milliseconds,
 * the high nibble of byte 6 is `0x7` (version 7), and the top two bits of byte 8 are
 * `0b10` (RFC 9562 variant).
 *
 * @note Thread-safety: `generate()` is thread-safe and uses a mutex-protected monotonic
 *       millisecond clock combined with libsodium's CSPRNG (`randombytes_buf`).
 *       Instances are immutable after construction and safe to share across threads.
 */
class PrefixedUuidV7 {
 public:
  /**
   * @brief Generates a new monotonic RFC 9562 UUIDv7 with the given entity prefix.
   * @param prefix Entity domain prefix to prepend.
   * @return Newly generated PrefixedUuidV7.
   * @throws std::runtime_error If libsodium fails to initialize.
   */
  static PrefixedUuidV7 generate(EntityPrefix prefix);

  /**
   * @brief Generates a UUIDv7 using a caller-supplied Unix millisecond timestamp.
   * @param prefix Entity domain prefix to prepend.
   * @param unix_ms Unix epoch timestamp in milliseconds (negative values are clamped to 0).
   * @return Newly generated PrefixedUuidV7 with CSPRNG random bits and the specified timestamp.
   * @note Primarily intended for deterministic unit tests and replay fixtures.
   */
  static PrefixedUuidV7 generate_with_timestamp_ms(EntityPrefix prefix, int64_t unix_ms);

  /**
   * @brief Parses and strictly validates `"<prefix>_<lowercase-uuidv7>"` format.
   *
   * Rejects uppercase hex characters, invalid prefixes, malformed hyphen positions,
   * non-v7 version nibbles, and non-RFC-9562 variant bits.
   *
   * @param text Candidate identifier string.
   * @return Parsed PrefixedUuidV7 on success, or `std::nullopt` if invalid.
   */
  static std::optional<PrefixedUuidV7> parse(std::string_view text);

  /**
   * @brief Parses a prefixed UUIDv7 and enforces that its prefix matches @p expected_prefix.
   * @param text Candidate identifier string.
   * @param expected_prefix Required EntityPrefix for the calling context.
   * @return Parsed PrefixedUuidV7 if valid and matching, otherwise `std::nullopt`.
   */
  static std::optional<PrefixedUuidV7> parse_expecting(std::string_view text,
                                                       EntityPrefix expected_prefix);

  /**
   * @brief Structural validation equivalent to checking `parse(text).has_value()`.
   * @param text Candidate identifier string.
   * @return `true` if @p text is a canonical prefixed RFC 9562 UUIDv7, `false` otherwise.
   */
  static bool is_valid(std::string_view text) noexcept;

  /// @brief Returns the entity domain prefix.
  EntityPrefix prefix() const noexcept { return prefix_; }
  /// @brief Returns the canonical 38-character lowercase string representation.
  const std::string& str() const noexcept { return canonical_; }
  /// @brief Returns the underlying 16-byte raw RFC 9562 UUIDv7 representation.
  const std::array<uint8_t, 16>& raw_bytes() const noexcept { return bytes_; }

  /**
   * @brief Extracts the 48-bit big-endian Unix epoch millisecond timestamp embedded in bytes 0..5.
   * @return Timestamp in milliseconds since 1970-01-01T00:00:00Z.
   */
  int64_t timestamp_ms() const noexcept;

  /// @brief Returns `true` if this identifier refers to a Track A persistent chat (`c_*`).
  bool is_track_a_chat() const noexcept { return prefix_ == EntityPrefix::ChatA; }
  /// @brief Returns `true` if this identifier refers to a Track B ephemeral session (`s_*`).
  bool is_track_b_session() const noexcept { return prefix_ == EntityPrefix::SecretB; }
  /// @brief Returns `true` if this identifier refers to a guest principal (`g_*`).
  bool is_guest() const noexcept { return prefix_ == EntityPrefix::Guest; }
  /// @brief Returns `true` if this identifier refers to a registered user (`u_*`).
  bool is_registered_user() const noexcept { return prefix_ == EntityPrefix::User; }

  /// @brief Value equality comparing prefix, raw bytes, and canonical string.
  bool operator==(const PrefixedUuidV7& other) const noexcept = default;

 private:
  /// @brief Private constructor enforcing validated prefix, raw bytes, and canonical text invariants.
  PrefixedUuidV7(EntityPrefix prefix, std::array<uint8_t, 16> bytes, std::string canonical);

  EntityPrefix prefix_;             ///< Validated domain-separation entity prefix.
  std::array<uint8_t, 16> bytes_;   ///< Raw 16-byte RFC 9562 UUIDv7 payload.
  std::string canonical_;           ///< Canonical 38-character lowercase `"<p>_<uuidv7>"` string.
};

}  // namespace teleneko::shared::identity

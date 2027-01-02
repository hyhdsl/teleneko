/**
 * @file canonical_serializer.hpp
 * @brief Deterministic, big-endian, length-prefixed, domain-separated serializer for signing and hashing.
 *
 * Protobuf serialization is intentionally non-canonical (field ordering, unknown fields, and
 * map iteration order can vary across implementations). Security invariant: all Ed25519
 * signatures, AEAD associated data (AAD), and Merkle hash-tree leaf preimages MUST be
 * constructed with CanonicalSerializer so every verifier reproduces the exact same byte sequence.
 */

#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace teleneko::shared::protocol {

/**
 * @brief Append-only deterministic binary serializer for cryptographic transcripts.
 *
 * Every transcript begins with a NUL-terminated ASCII domain-separation tag, preventing
 * cross-protocol signature or hash collisions. Variable-length fields are prefixed with
 * a 32-bit big-endian length to eliminate concatenation ambiguity.
 *
 * @note Thread-safety: A single CanonicalSerializer instance is not thread-safe for
 *       concurrent writes; distinct instances are fully independent and thread-safe.
 */
class CanonicalSerializer {
 public:
  /**
   * @brief Begins a canonical byte stream with an ASCII domain tag followed by `0x00`.
   * @param domain_tag Unique ASCII domain separator (e.g., `"teleneko.audit.leaf.v1"`).
   */
  explicit CanonicalSerializer(std::string_view domain_tag);

  /// @brief Appends an unsigned 8-bit integer.
  void write_u8(uint8_t value);
  /// @brief Appends an unsigned 32-bit integer in big-endian byte order.
  void write_u32(uint32_t value);
  /// @brief Appends an unsigned 64-bit integer in big-endian byte order.
  void write_u64(uint64_t value);
  /// @brief Appends a signed 64-bit integer encoded as two's-complement big-endian bytes.
  void write_i64(int64_t value);

  /**
   * @brief Appends `uint32_be(data.size())` followed by the exact raw bytes of @p data.
   * @param data Variable-length byte slice.
   * @throws std::length_error If `data.size()` exceeds `UINT32_MAX`.
   */
  void write_bytes(std::span<const uint8_t> data);

  /**
   * @brief Appends `uint32_be(text.size())` followed by the UTF-8 bytes of @p text.
   * @param text Variable-length string view.
   * @throws std::length_error If `text.size()` exceeds `UINT32_MAX`.
   */
  void write_string(std::string_view text);

  /**
   * @brief Appends raw fixed-size bytes without a length prefix (e.g., 32-byte SHA-256 digests).
   * @param data Fixed-width byte slice whose length is implied by the transcript schema.
   */
  void write_fixed_bytes(std::span<const uint8_t> data);

  /**
   * @brief Appends `uint32_be(items.size())` followed by each string sorted lexicographically.
   *
   * Sorting ensures set-valued fields (such as participant lists or permission scopes) yield
   * identical canonical bytes regardless of input container order.
   *
   * @param items Unordered list of strings to sort and serialize.
   * @throws std::length_error If `items.size()` exceeds `UINT32_MAX`.
   */
  void write_sorted_string_list(const std::vector<std::string>& items);

  /// @brief Returns the accumulated canonical byte buffer.
  const std::vector<uint8_t>& bytes() const noexcept { return buffer_; }
  /// @brief Returns a non-owning read-only span over the accumulated canonical bytes.
  std::span<const uint8_t> span() const noexcept { return buffer_; }

 private:
  std::vector<uint8_t> buffer_;  ///< Accumulated deterministic canonical transcript bytes.
};

}  // namespace teleneko::shared::protocol

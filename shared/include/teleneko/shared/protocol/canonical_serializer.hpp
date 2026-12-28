#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace teleneko::shared::protocol {

// Deterministic big-endian, length-prefixed, domain-separated byte serializer.
// All cryptographic signatures and Merkle leaf hashes MUST be computed over
// CanonicalSerializer output rather than raw Protobuf wire bytes.
class CanonicalSerializer {
 public:
  // Begins a canonical byte stream with ASCII domain tag + NUL byte (0x00).
  explicit CanonicalSerializer(std::string_view domain_tag);

  void write_u8(uint8_t value);
  void write_u32(uint32_t value);
  void write_u64(uint64_t value);
  void write_i64(int64_t value);

  // Writes uint32_be(len) followed by exact raw bytes.
  void write_bytes(std::span<const uint8_t> data);
  void write_string(std::string_view text);

  // Writes raw fixed-size bytes without length prefix (e.g., 32-byte SHA-256 digests).
  void write_fixed_bytes(std::span<const uint8_t> data);

  // Writes uint32_be(count) followed by each string sorted lexicographically.
  void write_sorted_string_list(const std::vector<std::string>& items);

  const std::vector<uint8_t>& bytes() const noexcept { return buffer_; }
  std::span<const uint8_t> span() const noexcept { return buffer_; }

 private:
  std::vector<uint8_t> buffer_;
};

}  // namespace teleneko::shared::protocol

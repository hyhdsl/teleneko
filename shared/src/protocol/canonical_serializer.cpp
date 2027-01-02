/**
 * @file canonical_serializer.cpp
 * @brief Implementation of CanonicalSerializer big-endian transcript encoding.
 *
 * Produces deterministic, injective byte streams for Ed25519 signing, AEAD AAD,
 * HKDF info, and Merkle tree preimages:
 * - Domain tag terminated by `0x00` isolates distinct protocol transcripts.
 * - Multi-byte integers are serialized big-endian (signed via two's-complement bit pattern).
 * - Variable-length slices/strings are prefixed by `uint32_be(len)` to prevent
 *   concatenation boundary collisions (`"ab"+"c"` vs `"a"+"bc"`).
 * - String sets are sorted lexicographically before encoding for order-independence.
 */

#include "teleneko/shared/protocol/canonical_serializer.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>

namespace teleneko::shared::protocol {

CanonicalSerializer::CanonicalSerializer(std::string_view domain_tag) {
  // Pre-allocate space for the domain tag, NUL terminator, and typical payload fields.
  buffer_.reserve(domain_tag.size() + 128);
  buffer_.insert(buffer_.end(), domain_tag.begin(), domain_tag.end());
  // Trailing 0x00 ensures domain tag boundaries cannot collide with subsequent fields.
  buffer_.push_back(0x00);
}

void CanonicalSerializer::write_u8(uint8_t value) { buffer_.push_back(value); }

void CanonicalSerializer::write_u32(uint32_t value) {
  buffer_.push_back(static_cast<uint8_t>((value >> 24U) & 0xFFU));
  buffer_.push_back(static_cast<uint8_t>((value >> 16U) & 0xFFU));
  buffer_.push_back(static_cast<uint8_t>((value >> 8U) & 0xFFU));
  buffer_.push_back(static_cast<uint8_t>(value & 0xFFU));
}

void CanonicalSerializer::write_u64(uint64_t value) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    buffer_.push_back(static_cast<uint8_t>((value >> static_cast<unsigned>(shift)) & 0xFFU));
  }
}

void CanonicalSerializer::write_i64(int64_t value) {
  // Two's-complement bit-preserving cast guarantees cross-platform determinism for negative timestamps.
  write_u64(static_cast<uint64_t>(value));
}

void CanonicalSerializer::write_bytes(std::span<const uint8_t> data) {
  // Guard against silent 32-bit length truncation on 64-bit platforms.
  if (data.size() > std::numeric_limits<uint32_t>::max()) {
    throw std::length_error("CanonicalSerializer: byte slice exceeds uint32_t max");
  }
  write_u32(static_cast<uint32_t>(data.size()));
  buffer_.insert(buffer_.end(), data.begin(), data.end());
}

void CanonicalSerializer::write_string(std::string_view text) {
  write_bytes(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}

void CanonicalSerializer::write_fixed_bytes(std::span<const uint8_t> data) {
  buffer_.insert(buffer_.end(), data.begin(), data.end());
}

void CanonicalSerializer::write_sorted_string_list(const std::vector<std::string>& items) {
  if (items.size() > std::numeric_limits<uint32_t>::max()) {
    throw std::length_error("CanonicalSerializer: string list exceeds uint32_t max");
  }
  std::vector<std::string> sorted = items;
  std::sort(sorted.begin(), sorted.end());
  write_u32(static_cast<uint32_t>(sorted.size()));
  for (const auto& item : sorted) {
    write_string(item);
  }
}

}  // namespace teleneko::shared::protocol

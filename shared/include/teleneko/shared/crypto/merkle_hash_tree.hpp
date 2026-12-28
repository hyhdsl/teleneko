#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace teleneko::shared::crypto {

enum class MerkleLeafKind : uint8_t {
  TrackAMessage = 1,
  TrackARecallTombstone = 2,
};

struct MerkleProofStep {
  std::array<uint8_t, 32> sibling_hash{};
  bool sibling_is_right = true;
};

// Domain-separated SHA-256 append-only Merkle tree for Track A tamper-evidence.
// Leaf hash: SHA-256(Canonical("teleneko.v1.merkle.leaf", 0x00, ...))
// Node hash: SHA-256("teleneko.v1.merkle.node\0" || 0x01 || left(32) || right(32))
class MerkleHashTree {
 public:
  static std::array<uint8_t, 32> compute_leaf_hash(
      std::string_view chat_id,
      uint64_t chat_seq,
      MerkleLeafKind kind,
      std::string_view entity_id,
      std::span<const uint8_t> canonical_digest_32,
      std::span<const uint8_t> sig_sender_64);

  static std::array<uint8_t, 32> compute_node_hash(
      const std::array<uint8_t, 32>& left,
      const std::array<uint8_t, 32>& right);

  // Computes root hash over an ordered list of leaf hashes.
  // Empty leaf list yields all-zero 32-byte digest.
  static std::array<uint8_t, 32> compute_root(
      const std::vector<std::array<uint8_t, 32>>& leaves);

  // Generates an inclusion proof for leaf at `leaf_index`.
  static std::optional<std::vector<MerkleProofStep>> generate_inclusion_proof(
      const std::vector<std::array<uint8_t, 32>>& leaves,
      size_t leaf_index);

  // Verifies an inclusion proof against `expected_root`.
  static bool verify_inclusion_proof(
      const std::array<uint8_t, 32>& leaf_hash,
      const std::vector<MerkleProofStep>& proof,
      const std::array<uint8_t, 32>& expected_root) noexcept;
};

}  // namespace teleneko::shared::crypto

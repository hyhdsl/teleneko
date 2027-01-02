/**
 * @file merkle_hash_tree.cpp
 * @brief Implementation of domain-separated SHA-256 Merkle root and inclusion proof verification.
 *
 * Second-preimage & malleability defenses:
 * - Distinct domain tags AND leading type prefix bytes (`0x00` for leaves under
 *   `"teleneko.v1.merkle.leaf"`, `0x01` for interior nodes under `"teleneko.v1.merkle.node"`).
 * - Unpaired trailing nodes on odd-length tree levels are promoted upward unchanged rather
 *   than duplicated, preventing CVE-2012-2459-style duplicate-leaf root collisions.
 */

#include "teleneko/shared/crypto/merkle_hash_tree.hpp"

#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::shared::crypto {

std::array<uint8_t, 32> MerkleHashTree::compute_leaf_hash(
    std::string_view chat_id,
    uint64_t chat_seq,
    MerkleLeafKind kind,
    std::string_view entity_id,
    std::span<const uint8_t> canonical_digest_32,
    std::span<const uint8_t> sig_sender_64) {
  // Leading 0x00 byte separates leaf preimages from interior nodes (0x01).
  protocol::CanonicalSerializer ser("teleneko.v1.merkle.leaf");
  ser.write_u8(0x00);
  ser.write_string(chat_id);
  ser.write_u64(chat_seq);
  ser.write_u8(static_cast<uint8_t>(kind));
  ser.write_string(entity_id);
  ser.write_fixed_bytes(canonical_digest_32);
  ser.write_fixed_bytes(sig_sender_64);
  return sha256_digest(ser.span());
}

std::array<uint8_t, 32> MerkleHashTree::compute_node_hash(
    const std::array<uint8_t, 32>& left,
    const std::array<uint8_t, 32>& right) {
  // Leading 0x01 byte strictly separates interior node preimages from leaf preimages (0x00).
  protocol::CanonicalSerializer ser("teleneko.v1.merkle.node");
  ser.write_u8(0x01);
  ser.write_fixed_bytes(left);
  ser.write_fixed_bytes(right);
  return sha256_digest(ser.span());
}

std::array<uint8_t, 32> MerkleHashTree::compute_root(
    const std::vector<std::array<uint8_t, 32>>& leaves) {
  if (leaves.empty()) {
    return std::array<uint8_t, 32>{};
  }

  std::vector<std::array<uint8_t, 32>> level = leaves;
  while (level.size() > 1) {
    std::vector<std::array<uint8_t, 32>> next_level;
    next_level.reserve((level.size() + 1) / 2);
    for (size_t i = 0; i < level.size(); i += 2) {
      if (i + 1 < level.size()) {
        next_level.push_back(compute_node_hash(level[i], level[i + 1]));
      } else {
        // Odd trailing node promoted without duplicating leaf to avoid second-preimage ambiguity.
        next_level.push_back(level[i]);
      }
    }
    level = std::move(next_level);
  }
  return level.front();
}

std::optional<std::vector<MerkleProofStep>> MerkleHashTree::generate_inclusion_proof(
    const std::vector<std::array<uint8_t, 32>>& leaves,
    size_t leaf_index) {
  if (leaf_index >= leaves.size()) {
    return std::nullopt;
  }

  std::vector<MerkleProofStep> proof;
  std::vector<std::array<uint8_t, 32>> level = leaves;
  size_t idx = leaf_index;

  while (level.size() > 1) {
    // Record the sibling of `idx` when one exists; an unpaired trailing even node is promoted
    // without a sibling step, matching compute_root().
    if ((idx % 2) == 0) {
      if (idx + 1 < level.size()) {
        proof.push_back(MerkleProofStep{level[idx + 1], true});
      }
    } else {
      proof.push_back(MerkleProofStep{level[idx - 1], false});
    }

    std::vector<std::array<uint8_t, 32>> next_level;
    next_level.reserve((level.size() + 1) / 2);
    for (size_t i = 0; i < level.size(); i += 2) {
      if (i + 1 < level.size()) {
        next_level.push_back(compute_node_hash(level[i], level[i + 1]));
      } else {
        next_level.push_back(level[i]);
      }
    }
    level = std::move(next_level);
    idx /= 2;
  }

  return proof;
}

bool MerkleHashTree::verify_inclusion_proof(
    const std::array<uint8_t, 32>& leaf_hash,
    const std::vector<MerkleProofStep>& proof,
    const std::array<uint8_t, 32>& expected_root) noexcept {
  try {
    // Fold leaf_hash upward through every sibling step and verify exact 32-byte equality with expected_root.
    std::array<uint8_t, 32> current = leaf_hash;
    for (const auto& step : proof) {
      if (step.sibling_is_right) {
        current = compute_node_hash(current, step.sibling_hash);
      } else {
        current = compute_node_hash(step.sibling_hash, current);
      }
    }
    return current == expected_root;
  } catch (...) {
    // Preserve noexcept contract if OpenSSL digest or allocation throws.
    return false;
  }
}

}  // namespace teleneko::shared::crypto

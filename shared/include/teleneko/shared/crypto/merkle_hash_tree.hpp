/**
 * @file merkle_hash_tree.hpp
 * @brief Domain-separated SHA-256 append-only Merkle hash tree for Track A tamper-evidence.
 *
 * Commits every Track A persisted message and recall tombstone into a verifiable checkpoint
 * root hash. Uses distinct domain tags and leading prefix bytes (`0x00` for leaves, `0x01` for
 * interior nodes) and promotes odd trailing nodes without duplication to prevent second-preimage
 * and leaf-extension attacks.
 *
 * @note Track isolation: Used strictly for Track A (`c_<uuidv7>`) audit checkpoints. Track B
 *       volatile sessions (`s_<uuidv7>`) never generate Merkle leaves or checkpoints.
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace teleneko::shared::crypto {

/**
 * @brief Discriminator identifying the Track A event type committed in a Merkle leaf.
 */
enum class MerkleLeafKind : uint8_t {
  TrackAMessage = 1,          ///< Persisted Track A chat message (`m_<uuidv7>`).
  TrackARecallTombstone = 2,  ///< Persisted Track A recall tombstone event (`r_<uuidv7>`).
};

/**
 * @brief Single step in a Merkle inclusion proof path from leaf to root.
 */
struct MerkleProofStep {
  /// 32-byte SHA-256 hash of the sibling node at this tree level.
  std::array<uint8_t, 32> sibling_hash{};
  /// `true` if @ref sibling_hash is the right child (`H(current, sibling)`), `false` if left (`H(sibling, current)`).
  bool sibling_is_right = true;
};

/**
 * @brief Stateless, thread-safe domain-separated SHA-256 Merkle hash tree for Track A auditability.
 *
 * Cryptographic construction:
 * - Leaf hash: `SHA-256(Canonical("teleneko.v1.merkle.leaf", 0x00, chat_id, chat_seq, kind, entity_id, canonical_digest_32, sig_sender_64))`
 * - Node hash: `SHA-256(Canonical("teleneko.v1.merkle.node", 0x01, left(32), right(32)))`
 * - Odd-length levels: The unpaired trailing node is promoted directly to the next level
 *   without duplicating it, avoiding CVE-2012-2459-style duplicate-leaf malleability.
 */
class MerkleHashTree {
 public:
  /**
   * @brief Computes a domain-separated 32-byte Merkle leaf hash for a Track A event.
   * @param chat_id Track A chat identifier (`c_<uuidv7>`).
   * @param chat_seq Monotonic per-chat sequence number.
   * @param kind Leaf event discriminator (message vs. recall tombstone).
   * @param entity_id Message (`m_*`) or recall (`r_*`) identifier.
   * @param canonical_digest_32 32-byte SHA-256 digest of the canonical event payload.
   * @param sig_sender_64 64-byte Ed25519 sender signature over the canonical event payload.
   * @return 32-byte SHA-256 leaf digest.
   */
  static std::array<uint8_t, 32> compute_leaf_hash(
      std::string_view chat_id,
      uint64_t chat_seq,
      MerkleLeafKind kind,
      std::string_view entity_id,
      std::span<const uint8_t> canonical_digest_32,
      std::span<const uint8_t> sig_sender_64);

  /**
   * @brief Computes a domain-separated 32-byte interior node hash from two child digests.
   * @param left 32-byte left child digest.
   * @param right 32-byte right child digest.
   * @return 32-byte SHA-256 parent digest.
   */
  static std::array<uint8_t, 32> compute_node_hash(
      const std::array<uint8_t, 32>& left,
      const std::array<uint8_t, 32>& right);

  /**
   * @brief Computes the Merkle root hash over an ordered sequence of leaf hashes.
   * @param leaves Ordered list of 32-byte leaf hashes.
   * @return 32-byte Merkle root digest, or an all-zero 32-byte array if @p leaves is empty.
   */
  static std::array<uint8_t, 32> compute_root(
      const std::vector<std::array<uint8_t, 32>>& leaves);

  /**
   * @brief Generates an inclusion proof path for the leaf at @p leaf_index.
   * @param leaves Ordered list of all 32-byte leaf hashes in the checkpoint window.
   * @param leaf_index Zero-based index of the target leaf in @p leaves.
   * @return Ordered vector of MerkleProofStep entries from bottom to top, or `std::nullopt`
   *         if @p leaf_index is out of bounds.
   */
  static std::optional<std::vector<MerkleProofStep>> generate_inclusion_proof(
      const std::vector<std::array<uint8_t, 32>>& leaves,
      size_t leaf_index);

  /**
   * @brief Verifies a Merkle inclusion proof against an expected checkpoint root hash.
   * @param leaf_hash 32-byte digest of the candidate leaf.
   * @param proof Inclusion proof steps returned by generate_inclusion_proof().
   * @param expected_root Trusted 32-byte checkpoint root hash.
   * @return `true` if folding @p leaf_hash through @p proof yields @p expected_root, `false` otherwise.
   */
  static bool verify_inclusion_proof(
      const std::array<uint8_t, 32>& leaf_hash,
      const std::vector<MerkleProofStep>& proof,
      const std::array<uint8_t, 32>& expected_root) noexcept;
};

}  // namespace teleneko::shared::crypto

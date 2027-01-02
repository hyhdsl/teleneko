/**
 * @file merkle_checkpoint_verifier.hpp
 * @brief Client-side verifier for server-signed Track A Merkle checkpoints and
 *        leaf inclusion proofs.
 *
 * Enables clients to independently detect silent database tampering, message
 * omission, or checkpoint chain rollback on Track A chats without trusting
 * server storage.
 *
 * Architectural role:
 * - Pins the server's checkpoint Ed25519 public key (initialized from TOFU /
 *   local vault) and verifies both contiguous checkpoint hash chains and
 *   per-message Merkle inclusion proofs.
 * - Supports authenticated `KEY-4` key rotation via `apply_key_rotation_cert()`
 *   so server checkpoint signing keys can roll over without breaking verification.
 *
 * Thread safety:
 * - `verify_checkpoint()` and `pinned_public_key()` are read-only once initialized,
 *   while `apply_key_rotation_cert()` mutates `server_pub_`; callers sharing an
 *   instance across threads must synchronize rotation against concurrent verification.
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "teleneko/shared/crypto/checkpoint_key_rotation.hpp"
#include "teleneko/shared/crypto/merkle_hash_tree.hpp"

namespace teleneko::client::state {

/**
 * @brief Client-side representation of a server-signed Track A Merkle checkpoint.
 */
struct ClientCheckpointView {
  std::string chat_id;                           ///< Track A chat identifier (`c_<uuidv7>`).
  uint64_t checkpoint_seq = 0;                   ///< Monotonically increasing checkpoint sequence number.
  uint64_t epoch = 1;                            ///< Chat epoch active when this checkpoint was sealed.
  uint64_t range_start_seq = 0;                  ///< First message sequence number covered by `merkle_root`.
  uint64_t range_end_seq = 0;                    ///< Last message sequence number covered by `merkle_root`.
  std::array<uint8_t, 32> prev_checkpoint_hash{}; ///< SHA-256 hash linking to the immediately preceding checkpoint.
  std::array<uint8_t, 32> merkle_root{};         ///< 32-byte SHA-256 Merkle root over the message range.
  std::array<uint8_t, 64> server_sig{};          ///< Server's Ed25519 signature over the canonical checkpoint record.
  int64_t created_at_ms = 0;                     ///< Server timestamp (Unix epoch milliseconds).
};

/**
 * @brief Verifies server-signed Track A Merkle checkpoints and chain continuity
 *        on the client to detect silent server DB tampering or rollback.
 */
class MerkleCheckpointVerifier {
 public:
  /**
   * @brief Constructs a verifier pinned to the server's checkpoint Ed25519 public key.
   * @param server_checkpoint_ed25519_pub 32-byte Ed25519 public key of the server.
   */
  explicit MerkleCheckpointVerifier(std::array<uint8_t, 32> server_checkpoint_ed25519_pub);

  /**
   * @brief Computes the canonical 32-byte link digest for a checkpoint:
   *        `SHA-256(Canonical("teleneko.v1.merkle.ckpt", chat_id, checkpoint_seq, merkle_root))`.
   */
  static std::array<uint8_t, 32> compute_checkpoint_hash(
      std::string_view chat_id,
      uint64_t checkpoint_seq,
      const std::array<uint8_t, 32>& merkle_root);

  /**
   * @brief Verifies a checkpoint's Ed25519 signature and optional hash-chain link.
   *
   * When `previous` is provided, verifies that `current` belongs to the same
   * chat, increments `checkpoint_seq` by exactly 1, and carries a
   * `prev_checkpoint_hash` equal to SHA-256 over the canonical serialization of
   * `(previous.chat_id, previous.checkpoint_seq, previous.merkle_root)`.
   * Then verifies `current.server_sig` over `Canonical("teleneko.v1.merkle.ckpt", ...)`.
   *
   * @param current Candidate checkpoint to authenticate.
   * @param previous Optional immediately preceding verified checkpoint.
   * @return `true` if chain linkage (when applicable) and Ed25519 signature are valid.
   */
  bool verify_checkpoint(const ClientCheckpointView& current,
                         const std::optional<ClientCheckpointView>& previous) const noexcept;

  /**
   * @brief Verifies that a Track A message leaf hash is included in a verified checkpoint.
   *
   * @param leaf_hash 32-byte SHA-256 leaf digest of the message.
   * @param proof Ordered Merkle audit path steps from leaf to root.
   * @param checkpoint Previously verified checkpoint supplying the expected `merkle_root`.
   * @return `true` if the recomputed root matches `checkpoint.merkle_root`.
   */
  static bool verify_leaf_inclusion(
      const std::array<uint8_t, 32>& leaf_hash,
      const std::vector<shared::crypto::MerkleProofStep>& proof,
      const ClientCheckpointView& checkpoint) noexcept;

  /**
   * @brief Smoothly rotates the pinned server checkpoint Ed25519 public key if and only if
   *        @p cert carries a valid Ed25519 signature from the currently pinned public key (`KEY-4`).
   *
   * On failure, the currently pinned public key remains strictly unchanged.
   */
  bool apply_key_rotation_cert(const shared::crypto::CheckpointKeyRotationCert& cert) noexcept;

  /// @brief Returns the currently pinned 32-byte server checkpoint Ed25519 public key.
  const std::array<uint8_t, 32>& pinned_public_key() const noexcept { return server_pub_; }

 private:
  std::array<uint8_t, 32> server_pub_{};  ///< Pinned 32-byte Ed25519 server checkpoint public key.
};

}  // namespace teleneko::client::state

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "teleneko/shared/crypto/merkle_hash_tree.hpp"

namespace teleneko::client::state {

struct ClientCheckpointView {
  std::string chat_id;
  uint64_t checkpoint_seq = 0;
  uint64_t epoch = 1;
  uint64_t range_start_seq = 0;
  uint64_t range_end_seq = 0;
  std::array<uint8_t, 32> prev_checkpoint_hash{};
  std::array<uint8_t, 32> merkle_root{};
  std::array<uint8_t, 64> server_sig{};
  int64_t created_at_ms = 0;
};

// Verifies server-signed Track A Merkle checkpoints and chain continuity on the client
// to detect silent server DB tampering or rollback.
class MerkleCheckpointVerifier {
 public:
  explicit MerkleCheckpointVerifier(std::array<uint8_t, 32> server_checkpoint_ed25519_pub);

  // Verifies Ed25519 signature over Canonical("teleneko.v1.merkle.ckpt", ...) and optional prev link.
  bool verify_checkpoint(const ClientCheckpointView& current,
                         const std::optional<ClientCheckpointView>& previous) const noexcept;

  static bool verify_leaf_inclusion(
      const std::array<uint8_t, 32>& leaf_hash,
      const std::vector<shared::crypto::MerkleProofStep>& proof,
      const ClientCheckpointView& checkpoint) noexcept;

 private:
  std::array<uint8_t, 32> server_pub_{};
};

}  // namespace teleneko::client::state

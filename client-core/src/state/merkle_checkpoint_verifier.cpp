/**
 * @file merkle_checkpoint_verifier.cpp
 * @brief Implementation of MerkleCheckpointVerifier hash-chain linkage,
 *        canonical Ed25519 signature verification, leaf inclusion proofs, and
 *        `KEY-4` signed server checkpoint key rotation.
 */

#include "teleneko/client/state/merkle_checkpoint_verifier.hpp"

#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::client::state {

MerkleCheckpointVerifier::MerkleCheckpointVerifier(
    std::array<uint8_t, 32> server_checkpoint_ed25519_pub)
    : server_pub_(server_checkpoint_ed25519_pub) {}

std::array<uint8_t, 32> MerkleCheckpointVerifier::compute_checkpoint_hash(
    std::string_view chat_id,
    uint64_t checkpoint_seq,
    const std::array<uint8_t, 32>& merkle_root) {
  shared::protocol::CanonicalSerializer ser("teleneko.v1.merkle.ckpt");
  ser.write_string(chat_id);
  ser.write_u64(checkpoint_seq);
  ser.write_fixed_bytes(merkle_root);
  return shared::crypto::sha256_digest(ser.span());
}

bool MerkleCheckpointVerifier::verify_checkpoint(
    const ClientCheckpointView& current,
    const std::optional<ClientCheckpointView>& previous) const noexcept {
  try {
    if (previous.has_value()) {
      // Enforce strict per-chat, contiguous sequence progression (no gaps or rollbacks).
      if (current.chat_id != previous->chat_id ||
          current.checkpoint_seq != previous->checkpoint_seq + 1) {
        return false;
      }
      // Recompute the canonical link digest of the preceding checkpoint.
      const auto expected_prev_hash = compute_checkpoint_hash(
          previous->chat_id, previous->checkpoint_seq, previous->merkle_root);
      if (current.prev_checkpoint_hash != expected_prev_hash) {
        return false;
      }
    }

    // Reconstruct the exact canonical byte payload signed by the server.
    shared::protocol::CanonicalSerializer ser("teleneko.v1.merkle.ckpt");
    ser.write_string(current.chat_id);
    ser.write_u64(current.checkpoint_seq);
    ser.write_u64(current.epoch);
    ser.write_u64(current.range_start_seq);
    ser.write_u64(current.range_end_seq);
    ser.write_fixed_bytes(current.prev_checkpoint_hash);
    ser.write_fixed_bytes(current.merkle_root);
    ser.write_i64(current.created_at_ms);

    return shared::crypto::ed25519_verify(ser.span(), current.server_sig, server_pub_);
  } catch (...) {
    // Fail closed across the noexcept boundary if canonical serialization allocates and throws.
    return false;
  }
}

bool MerkleCheckpointVerifier::verify_leaf_inclusion(
    const std::array<uint8_t, 32>& leaf_hash,
    const std::vector<shared::crypto::MerkleProofStep>& proof,
    const ClientCheckpointView& checkpoint) noexcept {
  // Delegate audit-path hashing to shared MerkleHashTree against the verified root.
  return shared::crypto::MerkleHashTree::verify_inclusion_proof(
      leaf_hash, proof, checkpoint.merkle_root);
}

bool MerkleCheckpointVerifier::apply_key_rotation_cert(
    const shared::crypto::CheckpointKeyRotationCert& cert) noexcept {
  // Verify the rotation certificate is signed by the *currently pinned* key before
  // transitioning (fail-closed: server_pub_ stays unchanged on any verification error).
  if (!shared::crypto::verify_checkpoint_key_rotation(cert, server_pub_)) {
    return false;
  }
  server_pub_ = cert.new_ed25519_pub;
  return true;
}

}  // namespace teleneko::client::state

/**
 * @file offline_audit_decryptor.cpp
 * @brief Implementation of offline Track A retained-message decryption (single & multi-auditor).
 *
 * Reconstructs the `DualKeyEnvelope` and `DualKeyEnvelopeContext` from a persisted
 * `RetainedMessageRecord` and delegates cryptographic unwrapping to
 * `shared::crypto::open_dual_key_envelope_*` and `decrypt_audit_dek_share_offline`.
 */
#include "teleneko/server/audit/offline_audit_decryptor.hpp"

#include <algorithm>

#include "teleneko/shared/crypto/dual_key_envelope.hpp"

namespace teleneko::server::audit {

namespace {

/// Validates fixed-size 24-byte XChaCha20-Poly1305 nonces and maps a persisted
/// `RetainedMessageRecord` into the cryptographic `DualKeyEnvelope` + AAD context
/// (`chat_id`, `message_id`, `epoch`, `audit_key_version`) required for AEAD verification.
bool build_envelope_and_context(const storage::RetainedMessageRecord& retained,
                                shared::crypto::DualKeyEnvelope* env_out,
                                shared::crypto::DualKeyEnvelopeContext* ctx_out) {
  // Reject malformed or truncated records before touching libsodium AEAD primitives.
  if (retained.content_nonce.size() != 24 || retained.group_wrap_nonce.size() != 24) {
    return false;
  }
  env_out->ciphertext = retained.ciphertext;
  std::copy(retained.content_nonce.begin(), retained.content_nonce.end(),
            env_out->content_nonce.begin());
  env_out->wrapped_dek_group = retained.wrapped_dek_group;
  std::copy(retained.group_wrap_nonce.begin(), retained.group_wrap_nonce.end(),
            env_out->group_wrap_nonce.begin());
  env_out->wrapped_dek_audit = retained.wrapped_dek_audit;
  env_out->audit_key_version = retained.audit_key_version;

  // Bind the envelope decryption to the exact storage coordinates via AAD so envelopes
  // cannot be transplanted across chats, epochs, or message IDs without detection.
  ctx_out->chat_id = retained.chat_id;
  ctx_out->message_id = retained.message_id;
  ctx_out->epoch = retained.epoch;
  ctx_out->audit_key_version = retained.audit_key_version;
  return true;
}

}  // namespace

std::optional<shared::crypto::SecureByteBuffer> decrypt_retained_message_offline(
    const storage::RetainedMessageRecord& retained,
    const shared::crypto::SecureByteBuffer& tak_x25519_secret_key) {
  shared::crypto::DualKeyEnvelope env;
  shared::crypto::DualKeyEnvelopeContext ctx;
  if (!build_envelope_and_context(retained, &env, &ctx)) {
    return std::nullopt;
  }
  // Single / AnyOfN unwrapping; intentionally fails closed on AllOfN envelopes.
  return shared::crypto::open_dual_key_envelope_for_audit(ctx, env, tak_x25519_secret_key);
}

std::optional<shared::crypto::AuditDecryptedShare> decrypt_retained_audit_share_offline(
    const storage::RetainedMessageRecord& retained,
    const shared::crypto::SecureByteBuffer& tak_x25519_secret_key) {
  shared::crypto::DualKeyEnvelope env;
  shared::crypto::DualKeyEnvelopeContext ctx;
  if (!build_envelope_and_context(retained, &env, &ctx)) {
    return std::nullopt;
  }
  // Air-gapped per-auditor step: unwraps only the slot matching `tak_x25519_secret_key`.
  return shared::crypto::decrypt_audit_dek_share_offline(ctx, env, tak_x25519_secret_key);
}

std::optional<shared::crypto::SecureByteBuffer> decrypt_retained_message_from_shares_offline(
    const storage::RetainedMessageRecord& retained,
    std::span<const shared::crypto::AuditDecryptedShare> shares) {
  shared::crypto::DualKeyEnvelope env;
  shared::crypto::DualKeyEnvelopeContext ctx;
  if (!build_envelope_and_context(retained, &env, &ctx)) {
    return std::nullopt;
  }
  // Combines all collected XOR shares (AllOfN) or a single share (Single/AnyOfN) to open payload.
  return shared::crypto::open_dual_key_envelope_from_audit_shares(ctx, env, shares);
}

std::optional<shared::crypto::SecureByteBuffer> decrypt_retained_message_multi_offline(
    const storage::RetainedMessageRecord& retained,
    std::span<const shared::crypto::SecureByteBuffer> auditor_secret_keys) {
  shared::crypto::DualKeyEnvelope env;
  shared::crypto::DualKeyEnvelopeContext ctx;
  if (!build_envelope_and_context(retained, &env, &ctx)) {
    return std::nullopt;
  }
  // Unified convenience path supporting Single, AnyOfN, and AllOfN given the participating keys.
  return shared::crypto::open_dual_key_envelope_for_multi_audit(ctx, env, auditor_secret_keys);
}

}  // namespace teleneko::server::audit

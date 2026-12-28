/**
 * @file offline_audit_decryptor.cpp
 * @brief Implementation of offline Track A retained-message decryption using `TAK_priv`.
 *
 * Reconstructs the `DualKeyEnvelope` and `DualKeyEnvelopeContext` from a persisted
 * `RetainedMessageRecord` and delegates cryptographic unwrapping to
 * `shared::crypto::open_dual_key_envelope_for_audit()`.
 */
#include "teleneko/server/audit/offline_audit_decryptor.hpp"

#include <algorithm>

#include "teleneko/shared/crypto/dual_key_envelope.hpp"

namespace teleneko::server::audit {

std::optional<shared::crypto::SecureByteBuffer> decrypt_retained_message_offline(
    const storage::RetainedMessageRecord& retained,
    const shared::crypto::SecureByteBuffer& tak_x25519_secret_key) {
  // XChaCha20-Poly1305 requires 24-byte nonces for both content encryption and group DEK wrapping.
  if (retained.content_nonce.size() != 24 || retained.group_wrap_nonce.size() != 24) {
    return std::nullopt;
  }

  // Reassemble the dual-key envelope from persisted storage columns.
  shared::crypto::DualKeyEnvelope env;
  env.ciphertext = retained.ciphertext;
  std::copy(retained.content_nonce.begin(), retained.content_nonce.end(), env.content_nonce.begin());
  env.wrapped_dek_group = retained.wrapped_dek_group;
  std::copy(retained.group_wrap_nonce.begin(),
            retained.group_wrap_nonce.end(),
            env.group_wrap_nonce.begin());
  env.wrapped_dek_audit = retained.wrapped_dek_audit;
  env.audit_key_version = retained.audit_key_version;

  // Bind the exact AAD context (chat_id, message_id, epoch, audit_key_version) verified during AEAD open.
  shared::crypto::DualKeyEnvelopeContext ctx;
  ctx.chat_id = retained.chat_id;
  ctx.message_id = retained.message_id;
  ctx.epoch = retained.epoch;
  ctx.audit_key_version = retained.audit_key_version;

  return shared::crypto::open_dual_key_envelope_for_audit(ctx, env, tak_x25519_secret_key);
}

}  // namespace teleneko::server::audit

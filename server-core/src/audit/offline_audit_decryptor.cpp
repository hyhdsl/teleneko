#include "teleneko/server/audit/offline_audit_decryptor.hpp"

#include <algorithm>

#include "teleneko/shared/crypto/dual_key_envelope.hpp"

namespace teleneko::server::audit {

std::optional<shared::crypto::SecureByteBuffer> decrypt_retained_message_offline(
    const storage::RetainedMessageRecord& retained,
    const shared::crypto::SecureByteBuffer& tak_x25519_secret_key) {
  if (retained.content_nonce.size() != 24 || retained.group_wrap_nonce.size() != 24) {
    return std::nullopt;
  }

  shared::crypto::DualKeyEnvelope env;
  env.ciphertext = retained.ciphertext;
  std::copy(retained.content_nonce.begin(), retained.content_nonce.end(), env.content_nonce.begin());
  env.wrapped_dek_group = retained.wrapped_dek_group;
  std::copy(retained.group_wrap_nonce.begin(),
            retained.group_wrap_nonce.end(),
            env.group_wrap_nonce.begin());
  env.wrapped_dek_audit = retained.wrapped_dek_audit;
  env.audit_key_version = retained.audit_key_version;

  shared::crypto::DualKeyEnvelopeContext ctx;
  ctx.chat_id = retained.chat_id;
  ctx.message_id = retained.message_id;
  ctx.epoch = retained.epoch;
  ctx.audit_key_version = retained.audit_key_version;

  return shared::crypto::open_dual_key_envelope_for_audit(ctx, env, tak_x25519_secret_key);
}

}  // namespace teleneko::server::audit

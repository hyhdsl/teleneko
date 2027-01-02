#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <vector>

#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"

namespace {

struct StaticAuditFixture {
  teleneko::shared::crypto::X25519KeyPair kp_a;
  teleneko::shared::crypto::X25519KeyPair kp_b;
  teleneko::shared::crypto::AuditPolicyConfig single_policy;
  teleneko::shared::crypto::AuditPolicyConfig any_policy;
  teleneko::shared::crypto::AuditPolicyConfig all_policy;
  std::array<uint8_t, 32> group_key{};

  StaticAuditFixture()
      : kp_a(teleneko::shared::crypto::X25519KeyPair::generate()),
        kp_b(teleneko::shared::crypto::X25519KeyPair::generate()) {
    group_key.fill(0x42U);

    single_policy.mode = teleneko::shared::crypto::AuditPolicyMode::Single;
    single_policy.auditors = {{"auditor-a", kp_a.public_key}};

    any_policy.mode = teleneko::shared::crypto::AuditPolicyMode::AnyOfN;
    any_policy.auditors = {{"auditor-a", kp_a.public_key}, {"auditor-b", kp_b.public_key}};

    all_policy.mode = teleneko::shared::crypto::AuditPolicyMode::AllOfN;
    all_policy.auditors = {{"auditor-a", kp_a.public_key}, {"auditor-b", kp_b.public_key}};
  }
};

const StaticAuditFixture& fixture() {
  static const StaticAuditFixture f;
  return f;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace teleneko::shared::crypto;

  if (size == 0U || size > 65536U) {
    return 0;
  }
  const auto& fx = fixture();

  DualKeyEnvelope env;
  env.audit_key_version = 1;
  env.wrapped_dek_audit.assign(data, data + size);
  if (size >= 48U) {
    std::memcpy(env.content_nonce.data(), data, 24U);
    std::memcpy(env.group_wrap_nonce.data(), data + 24U, 24U);
    const size_t wrap_len = std::min<size_t>(size - 48U, 48U);
    env.wrapped_dek_group.assign(data + 48U, data + 48U + wrap_len);
    env.ciphertext.assign(data + 48U + wrap_len, data + size);
  }

  DualKeyEnvelopeContext ctx;
  ctx.chat_id = "c_01950000-0000-7000-8000-000000000001";
  ctx.message_id = "m_01950000-0000-7000-8000-000000000002";
  ctx.epoch = 1;
  ctx.audit_key_version = 1;

  (void)inspect_envelope_audit_mode(env);
  std::string err;
  (void)validate_audit_blob_against_policy(env.wrapped_dek_audit, 1, 1, fx.single_policy, &err);
  (void)validate_audit_blob_against_policy(env.wrapped_dek_audit, 1, 1, fx.any_policy, &err);
  (void)validate_audit_blob_against_policy(env.wrapped_dek_audit, 1, 1, fx.all_policy, &err);
  (void)open_dual_key_envelope_as_member(ctx, env, fx.group_key);
  (void)decrypt_audit_dek_share_offline(ctx, env, fx.kp_a.secret_key);
  (void)open_dual_key_envelope_for_audit(ctx, env, fx.kp_a.secret_key);
  return 0;
}

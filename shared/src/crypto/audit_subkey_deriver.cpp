/**
 * @file audit_subkey_deriver.cpp
 * @brief Implementation of hardened HKDF-SHA256 Tenant Audit Key (TAK) subkey derivation.
 */

#include "teleneko/shared/crypto/audit_subkey_deriver.hpp"

#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::shared::crypto {

namespace {

constexpr std::string_view kMasterSalt = "teleneko.v1.tak.master_salt";

}  // namespace

SecureByteBuffer AuditSubkeyDeriver::generate_master_seed() {
  return SecureByteBuffer::random(kMasterSeedBytes);
}

std::optional<DerivedAuditSubkey> AuditSubkeyDeriver::derive_subkey(
    std::span<const uint8_t> master_seed,
    uint32_t key_version,
    std::string_view scope_label) {
  if (master_seed.size() != kMasterSeedBytes || key_version == 0 || scope_label.empty()) {
    return std::nullopt;
  }

  protocol::CanonicalSerializer info("teleneko.v1.tak.subkey");
  info.write_u32(key_version);
  info.write_string(scope_label);

  const std::span<const uint8_t> salt(
      reinterpret_cast<const uint8_t*>(kMasterSalt.data()), kMasterSalt.size());
  auto derived_secret = hkdf_sha256(master_seed, salt, info.span(), X25519KeyPair::kKeyBytes);
  if (!derived_secret.has_value()) {
    return std::nullopt;
  }

  auto kp = X25519KeyPair::from_secret_key(derived_secret->span());
  derived_secret->wipe();
  if (!kp.has_value()) {
    return std::nullopt;
  }

  DerivedAuditSubkey out;
  out.key_version = key_version;
  out.scope_label = std::string(scope_label);
  out.keypair = std::move(*kp);
  return out;
}

}  // namespace teleneko::shared::crypto

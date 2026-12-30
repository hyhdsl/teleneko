/**
 * @file checkpoint_key_rotation.cpp
 * @brief Implementation of `CheckpointKeyRotationCert` signing and verification (`KEY-4`).
 */

#include "teleneko/shared/crypto/checkpoint_key_rotation.hpp"

#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::shared::crypto {

namespace {

std::vector<uint8_t> build_rotation_preimage(uint32_t key_version,
                                             const std::array<uint8_t, 32>& old_pub,
                                             const std::array<uint8_t, 32>& new_pub,
                                             int64_t valid_from_ms) {
  protocol::CanonicalSerializer ser("teleneko.v1.ckpt.key_rotation");
  ser.write_u32(key_version);
  ser.write_fixed_bytes(old_pub);
  ser.write_fixed_bytes(new_pub);
  ser.write_i64(valid_from_ms);
  return std::vector<uint8_t>(ser.span().begin(), ser.span().end());
}

}  // namespace

std::optional<CheckpointKeyRotationCert> sign_checkpoint_key_rotation(
    const Ed25519KeyPair& old_keypair,
    const std::array<uint8_t, 32>& new_ed25519_pub,
    uint32_t key_version,
    int64_t valid_from_ms) {
  if (key_version < 2U || old_keypair.public_key == new_ed25519_pub) {
    return std::nullopt;
  }
  const auto preimage =
      build_rotation_preimage(key_version, old_keypair.public_key, new_ed25519_pub, valid_from_ms);
  const auto sig = ed25519_sign(preimage, old_keypair.secret_key);
  if (!sig.has_value()) {
    return std::nullopt;
  }
  CheckpointKeyRotationCert cert;
  cert.key_version = key_version;
  cert.old_ed25519_pub = old_keypair.public_key;
  cert.new_ed25519_pub = new_ed25519_pub;
  cert.valid_from_ms = valid_from_ms;
  cert.signed_by_old_key = *sig;
  return cert;
}

bool verify_checkpoint_key_rotation(const CheckpointKeyRotationCert& cert,
                                    const std::array<uint8_t, 32>& expected_old_pub) noexcept {
  try {
    if (cert.key_version < 2U || cert.old_ed25519_pub != expected_old_pub ||
        cert.new_ed25519_pub == expected_old_pub) {
      return false;
    }
    const auto preimage = build_rotation_preimage(
        cert.key_version, cert.old_ed25519_pub, cert.new_ed25519_pub, cert.valid_from_ms);
    return ed25519_verify(preimage, cert.signed_by_old_key, expected_old_pub);
  } catch (...) {
    return false;
  }
}

}  // namespace teleneko::shared::crypto

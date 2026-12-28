/**
 * @file dual_key_envelope.cpp
 * @brief Implementation of Track A DualKeyEnvelope sealing and member/audit unsealing.
 */

#include "teleneko/shared/crypto/dual_key_envelope.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>

#include "teleneko/shared/crypto/aead_cipher.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::shared::crypto {

namespace {

constexpr size_t kDekBytes = 32;
/// Fixed wire size of `wrapped_dek_audit`: eph_pk(32) + iv(12) + ct(32) + tag(16) = 92 bytes.
constexpr size_t kAuditWrappedTotalBytes =
    X25519KeyPair::kKeyBytes + Aes256GcmCipher::kIvBytes + kDekBytes + Aes256GcmCipher::kTagBytes;

/**
 * @brief Constructs canonical AEAD associated data binding chat, message, epoch, and TAK version.
 */
std::vector<uint8_t> build_envelope_aad(const DualKeyEnvelopeContext& ctx) {
  protocol::CanonicalSerializer ser("teleneko.v1.track_a.aad");
  ser.write_string(ctx.chat_id);
  ser.write_string(ctx.message_id);
  ser.write_u64(ctx.epoch);
  ser.write_u32(ctx.audit_key_version);
  return ser.bytes();
}

/**
 * @brief Constructs domain-separated HKDF `info` binding the audit wrap key to this message context.
 */
std::vector<uint8_t> build_audit_wrap_info(const DualKeyEnvelopeContext& ctx) {
  protocol::CanonicalSerializer ser("teleneko.v1.audit.wrap");
  ser.write_string(ctx.chat_id);
  ser.write_string(ctx.message_id);
  ser.write_u64(ctx.epoch);
  ser.write_u32(ctx.audit_key_version);
  return ser.bytes();
}

/**
 * @brief Builds the 64-byte HKDF salt `eph_pk(32) || tak_pk(32)` to bind both DH public keys.
 */
std::array<uint8_t, 64> build_audit_salt(std::span<const uint8_t> eph_pk,
                                         std::span<const uint8_t> tak_pk) {
  std::array<uint8_t, 64> salt{};
  std::copy(eph_pk.begin(), eph_pk.end(), salt.begin());
  std::copy(tak_pk.begin(), tak_pk.end(), salt.begin() + 32);
  return salt;
}

}  // namespace

std::optional<DualKeyEnvelope> seal_dual_key_envelope(
    const DualKeyEnvelopeContext& ctx,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> group_sender_wrap_key,
    std::span<const uint8_t> tak_x25519_public_key) {
  if (group_sender_wrap_key.size() != XChaCha20Poly1305Cipher::kKeyBytes ||
      tak_x25519_public_key.size() != X25519KeyPair::kKeyBytes) {
    return std::nullopt;
  }

  const auto aad = build_envelope_aad(ctx);

  // 1. Fresh random 256-bit DEK wiped automatically on scope exit.
  SecureByteBuffer dek = SecureByteBuffer::random(kDekBytes);

  // 2. Encrypt content under DEK using XChaCha20-Poly1305.
  const auto content_nonce = XChaCha20Poly1305Cipher::generate_nonce();
  auto ciphertext = XChaCha20Poly1305Cipher::encrypt(dek.span(), content_nonce, plaintext, aad);
  if (!ciphertext.has_value()) {
    return std::nullopt;
  }

  // 3. Wrap DEK under group epoch sender wrap key.
  const auto group_nonce = XChaCha20Poly1305Cipher::generate_nonce();
  auto wrapped_group =
      XChaCha20Poly1305Cipher::encrypt(group_sender_wrap_key, group_nonce, dek.span(), aad);
  if (!wrapped_group.has_value()) {
    return std::nullopt;
  }

  // 4. Wrap DEK under offline Tenant Audit Public Key (TAK_pub):
  //    X25519(eph_sk, TAK_pub) -> HKDF-SHA256 -> AES-256-GCM.
  X25519KeyPair eph = X25519KeyPair::generate();
  auto shared = x25519_shared_secret(eph.secret_key, tak_x25519_public_key);
  if (!shared.has_value()) {
    return std::nullopt;
  }

  const auto salt = build_audit_salt(eph.public_key, tak_x25519_public_key);
  const auto info = build_audit_wrap_info(ctx);
  auto audit_wrap_key = hkdf_sha256(shared->span(), salt, info, Aes256GcmCipher::kKeyBytes);
  if (!audit_wrap_key.has_value()) {
    return std::nullopt;
  }

  const auto iv = Aes256GcmCipher::generate_iv();
  auto audit_ct = Aes256GcmCipher::encrypt(audit_wrap_key->span(), iv, dek.span(), aad);
  if (!audit_ct.has_value() || audit_ct->size() != kDekBytes + Aes256GcmCipher::kTagBytes) {
    return std::nullopt;
  }

  // Pack the audit wrap blob: eph_x25519_pk(32) || iv(12) || aes256gcm_ct(32) || tag(16).
  std::vector<uint8_t> wrapped_audit;
  wrapped_audit.reserve(kAuditWrappedTotalBytes);
  wrapped_audit.insert(wrapped_audit.end(), eph.public_key.begin(), eph.public_key.end());
  wrapped_audit.insert(wrapped_audit.end(), iv.begin(), iv.end());
  wrapped_audit.insert(wrapped_audit.end(), audit_ct->begin(), audit_ct->end());

  DualKeyEnvelope env;
  env.ciphertext = std::move(*ciphertext);
  env.content_nonce = content_nonce;
  env.wrapped_dek_group = std::move(*wrapped_group);
  env.group_wrap_nonce = group_nonce;
  env.wrapped_dek_audit = std::move(wrapped_audit);
  env.audit_key_version = ctx.audit_key_version;
  return env;
}

std::optional<SecureByteBuffer> open_dual_key_envelope_as_member(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    std::span<const uint8_t> group_sender_wrap_key) {
  if (envelope.audit_key_version != ctx.audit_key_version ||
      group_sender_wrap_key.size() != XChaCha20Poly1305Cipher::kKeyBytes) {
    return std::nullopt;
  }

  const auto aad = build_envelope_aad(ctx);
  auto dek = XChaCha20Poly1305Cipher::decrypt(
      group_sender_wrap_key, envelope.group_wrap_nonce, envelope.wrapped_dek_group, aad);
  if (!dek.has_value() || dek->size() != kDekBytes) {
    return std::nullopt;
  }

  return XChaCha20Poly1305Cipher::decrypt(
      dek->span(), envelope.content_nonce, envelope.ciphertext, aad);
}

std::optional<SecureByteBuffer> open_dual_key_envelope_for_audit(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    const SecureByteBuffer& tak_x25519_secret_key) {
  if (envelope.audit_key_version != ctx.audit_key_version ||
      tak_x25519_secret_key.size() != X25519KeyPair::kKeyBytes ||
      envelope.wrapped_dek_audit.size() != kAuditWrappedTotalBytes) {
    return std::nullopt;
  }

  // Derive TAK_pub from TAK_priv to reconstruct the HKDF salt deterministically.
  std::array<uint8_t, X25519KeyPair::kKeyBytes> tak_pub{};
  if (crypto_scalarmult_base(tak_pub.data(), tak_x25519_secret_key.data()) != 0) {
    return std::nullopt;
  }

  const std::span<const uint8_t> blob = envelope.wrapped_dek_audit;
  const auto eph_pk = blob.subspan(0, X25519KeyPair::kKeyBytes);
  const auto iv = blob.subspan(X25519KeyPair::kKeyBytes, Aes256GcmCipher::kIvBytes);
  const auto ct_and_tag = blob.subspan(X25519KeyPair::kKeyBytes + Aes256GcmCipher::kIvBytes);

  auto shared = x25519_shared_secret(tak_x25519_secret_key, eph_pk);
  if (!shared.has_value()) {
    return std::nullopt;
  }

  const auto salt = build_audit_salt(eph_pk, tak_pub);
  const auto info = build_audit_wrap_info(ctx);
  auto audit_wrap_key = hkdf_sha256(shared->span(), salt, info, Aes256GcmCipher::kKeyBytes);
  if (!audit_wrap_key.has_value()) {
    return std::nullopt;
  }

  const auto aad = build_envelope_aad(ctx);
  auto dek = Aes256GcmCipher::decrypt(audit_wrap_key->span(), iv, ct_and_tag, aad);
  if (!dek.has_value() || dek->size() != kDekBytes) {
    return std::nullopt;
  }

  return XChaCha20Poly1305Cipher::decrypt(
      dek->span(), envelope.content_nonce, envelope.ciphertext, aad);
}

}  // namespace teleneko::shared::crypto

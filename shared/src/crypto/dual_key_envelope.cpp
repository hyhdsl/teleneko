/**
 * @file dual_key_envelope.cpp
 * @brief Implementation of Track A DualKeyEnvelope sealing and single-/multi-auditor unsealing.
 *
 * Cryptographic & wire invariants:
 * - Content encryption: 256-bit random DEK (held in `SecureByteBuffer`) + XChaCha20-Poly1305
 *   with canonical AAD `Canonical("teleneko.v1.track_a.aad", chat_id, message_id, epoch, audit_key_version)`.
 * - Group wrap: XChaCha20-Poly1305(group_sender_wrap_key, DEK, AAD).
 * - Offline audit wrap:
 *   - v1 (`Single`, 92 bytes): `eph_x25519_pub(32) || iv(12) || aes256gcm_ct(32) || tag(16)`.
 *   - v2 (`AnyOfN` / `AllOfN`): `"TNMA"(4) || ver(1)=2 || mode(1) || count(1) || count * [key_id(8) || slot(92)]`.
 * - Each audit slot derives its AES-256-GCM wrap key via HKDF-SHA256 with 64-byte contributory
 *   salt `eph_pk || tak_pk` and domain-separated info/AAD binding `(mode, slot_index, total_slots)`.
 * - `AllOfN` XOR secret sharing uses `SecureByteBuffer` for every share and reconstructed DEK so
 *   no partial share or reconstructed key ever lingers unzeroized on the heap.
 */

#include "teleneko/shared/crypto/dual_key_envelope.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <set>

#include "teleneko/shared/crypto/aead_cipher.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::shared::crypto {

namespace {

constexpr size_t kDekBytes = 32;
/// Fixed wire size of a single X25519+AES-256-GCM audit slot: eph_pk(32) + iv(12) + ct(32) + tag(16) = 92 bytes.
constexpr size_t kAuditWrappedSlotBytes =
    X25519KeyPair::kKeyBytes + Aes256GcmCipher::kIvBytes + kDekBytes + Aes256GcmCipher::kTagBytes;

/// 4-byte magic prefix identifying v2 multi-auditor `wrapped_dek_audit` envelopes ("TNMA").
constexpr std::array<uint8_t, 4> kMultiAuditMagic = {'T', 'N', 'M', 'A'};
constexpr uint8_t kMultiAuditFormatVersion = 2;
/// Header size for v2 multi-auditor blobs: magic(4) + version(1) + mode(1) + count(1) = 7 bytes.
constexpr size_t kMultiAuditHeaderBytes = 7;
/// Truncated SHA-256 key identifier prepended to each v2 slot for O(1) auditor matching.
constexpr size_t kAuditorKeyIdBytes = 8;
/// Total wire size of one v2 auditor slot: key_id(8) + slot_blob(92) = 100 bytes.
constexpr size_t kMultiAuditEntryBytes = kAuditorKeyIdBytes + kAuditWrappedSlotBytes;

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
 * @brief Constructs domain-separated HKDF `info` for legacy v1 single-auditor wrap keys.
 */
std::vector<uint8_t> build_v1_audit_wrap_info(const DualKeyEnvelopeContext& ctx) {
  protocol::CanonicalSerializer ser("teleneko.v1.audit.wrap");
  ser.write_string(ctx.chat_id);
  ser.write_string(ctx.message_id);
  ser.write_u64(ctx.epoch);
  ser.write_u32(ctx.audit_key_version);
  return ser.bytes();
}

/**
 * @brief Constructs domain-separated HKDF `info` for v2 multi-auditor slot wrap keys.
 *
 * Binding `(mode, slot_index, total_slots)` prevents cross-mode downgrade and slot-reordering.
 */
std::vector<uint8_t> build_v2_audit_wrap_info(const DualKeyEnvelopeContext& ctx,
                                              AuditPolicyMode mode,
                                              uint8_t slot_index,
                                              uint8_t total_slots) {
  protocol::CanonicalSerializer ser("teleneko.v2.audit.wrap");
  ser.write_string(ctx.chat_id);
  ser.write_string(ctx.message_id);
  ser.write_u64(ctx.epoch);
  ser.write_u32(ctx.audit_key_version);
  ser.write_u32(static_cast<uint32_t>(mode));
  ser.write_u32(slot_index);
  ser.write_u32(total_slots);
  return ser.bytes();
}

/**
 * @brief Constructs domain-separated AEAD AAD for v2 multi-auditor slots.
 */
std::vector<uint8_t> build_v2_audit_slot_aad(const DualKeyEnvelopeContext& ctx,
                                             AuditPolicyMode mode,
                                             uint8_t slot_index,
                                             uint8_t total_slots) {
  protocol::CanonicalSerializer ser("teleneko.v2.audit.slot.aad");
  ser.write_string(ctx.chat_id);
  ser.write_string(ctx.message_id);
  ser.write_u64(ctx.epoch);
  ser.write_u32(ctx.audit_key_version);
  ser.write_u32(static_cast<uint32_t>(mode));
  ser.write_u32(slot_index);
  ser.write_u32(total_slots);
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

/**
 * @brief Computes the 8-byte key identifier `SHA-256(tak_pub)[0..8]` for fast v2 slot lookup.
 */
std::array<uint8_t, kAuditorKeyIdBytes> compute_auditor_key_id(std::span<const uint8_t> tak_pub) {
  std::array<uint8_t, crypto_hash_sha256_BYTES> digest{};
  crypto_hash_sha256(digest.data(), tak_pub.data(), tak_pub.size());
  std::array<uint8_t, kAuditorKeyIdBytes> id{};
  std::copy_n(digest.begin(), kAuditorKeyIdBytes, id.begin());
  return id;
}

/**
 * @brief Wraps a 32-byte key/share under one X25519 auditor public key into a 92-byte slot blob.
 */
std::optional<std::array<uint8_t, kAuditWrappedSlotBytes>> wrap_audit_slot(
    std::span<const uint8_t> secret_32b,
    std::span<const uint8_t> tak_pub,
    std::span<const uint8_t> hkdf_info,
    std::span<const uint8_t> slot_aad) {
  if (secret_32b.size() != kDekBytes || tak_pub.size() != X25519KeyPair::kKeyBytes) {
    return std::nullopt;
  }

  X25519KeyPair eph = X25519KeyPair::generate();
  auto shared = x25519_shared_secret(eph.secret_key, tak_pub);
  if (!shared.has_value()) {
    return std::nullopt;
  }

  const auto salt = build_audit_salt(eph.public_key, tak_pub);
  auto audit_wrap_key = hkdf_sha256(shared->span(), salt, hkdf_info, Aes256GcmCipher::kKeyBytes);
  if (!audit_wrap_key.has_value()) {
    return std::nullopt;
  }

  const auto iv = Aes256GcmCipher::generate_iv();
  auto audit_ct = Aes256GcmCipher::encrypt(audit_wrap_key->span(), iv, secret_32b, slot_aad);
  if (!audit_ct.has_value() || audit_ct->size() != kDekBytes + Aes256GcmCipher::kTagBytes) {
    return std::nullopt;
  }

  std::array<uint8_t, kAuditWrappedSlotBytes> out{};
  auto it = std::copy(eph.public_key.begin(), eph.public_key.end(), out.begin());
  it = std::copy(iv.begin(), iv.end(), it);
  std::copy(audit_ct->begin(), audit_ct->end(), it);
  return out;
}

/**
 * @brief Unwraps a 92-byte audit slot blob using an auditor's X25519 private key.
 */
std::optional<SecureByteBuffer> unwrap_audit_slot(
    std::span<const uint8_t> slot_blob,
    const SecureByteBuffer& tak_priv,
    std::span<const uint8_t> tak_pub,
    std::span<const uint8_t> hkdf_info,
    std::span<const uint8_t> slot_aad) {
  if (slot_blob.size() != kAuditWrappedSlotBytes ||
      tak_priv.size() != X25519KeyPair::kKeyBytes ||
      tak_pub.size() != X25519KeyPair::kKeyBytes) {
    return std::nullopt;
  }

  const auto eph_pk = slot_blob.subspan(0, X25519KeyPair::kKeyBytes);
  const auto iv = slot_blob.subspan(X25519KeyPair::kKeyBytes, Aes256GcmCipher::kIvBytes);
  const auto ct_and_tag = slot_blob.subspan(X25519KeyPair::kKeyBytes + Aes256GcmCipher::kIvBytes);

  auto shared = x25519_shared_secret(tak_priv, eph_pk);
  if (!shared.has_value()) {
    return std::nullopt;
  }

  const auto salt = build_audit_salt(eph_pk, tak_pub);
  auto audit_wrap_key = hkdf_sha256(shared->span(), salt, hkdf_info, Aes256GcmCipher::kKeyBytes);
  if (!audit_wrap_key.has_value()) {
    return std::nullopt;
  }

  auto unwrapped = Aes256GcmCipher::decrypt(audit_wrap_key->span(), iv, ct_and_tag, slot_aad);
  if (!unwrapped.has_value() || unwrapped->size() != kDekBytes) {
    return std::nullopt;
  }
  return unwrapped;
}

/**
 * @brief Parsed v2 multi-auditor header fields.
 */
struct ParsedMultiAuditHeader {
  AuditPolicyMode mode = AuditPolicyMode::Single;
  uint8_t count = 0;
};

/**
 * @brief Validates and parses the header of `wrapped_dek_audit` for v1 or v2 envelopes.
 */
std::optional<ParsedMultiAuditHeader> parse_audit_blob_header(
    std::span<const uint8_t> blob) noexcept {
  if (blob.size() == kAuditWrappedSlotBytes) {
    return ParsedMultiAuditHeader{AuditPolicyMode::Single, 1};
  }
  if (blob.size() < kMultiAuditHeaderBytes) {
    return std::nullopt;
  }
  if (!std::equal(kMultiAuditMagic.begin(), kMultiAuditMagic.end(), blob.begin())) {
    return std::nullopt;
  }
  if (blob[4] != kMultiAuditFormatVersion) {
    return std::nullopt;
  }
  const uint8_t mode_raw = blob[5];
  const uint8_t count = blob[6];
  if (mode_raw == static_cast<uint8_t>(AuditPolicyMode::AnyOfN)) {
    if (count < 1 || count > kMaxAuditAuditors) {
      return std::nullopt;
    }
  } else if (mode_raw == static_cast<uint8_t>(AuditPolicyMode::AllOfN)) {
    if (count < 2 || count > kMaxAuditAuditors) {
      return std::nullopt;
    }
  } else {
    return std::nullopt;
  }

  const size_t expected_size = kMultiAuditHeaderBytes + static_cast<size_t>(count) * kMultiAuditEntryBytes;
  if (blob.size() != expected_size) {
    return std::nullopt;
  }
  return ParsedMultiAuditHeader{static_cast<AuditPolicyMode>(mode_raw), count};
}

/// Validates an auditor label (`1..64` ASCII `[a-zA-Z0-9._-]`).
bool is_valid_auditor_id(std::string_view id) noexcept {
  if (id.empty() || id.size() > 64) {
    return false;
  }
  for (const char ch : id) {
    const unsigned char u = static_cast<unsigned char>(ch);
    const bool ok = std::isalnum(u) != 0 || ch == '.' || ch == '_' || ch == '-';
    if (!ok) {
      return false;
    }
  }
  return true;
}

/// Rejects degenerate all-zero 32-byte X25519 public keys (invalid low-order point).
bool is_all_zero_key(const std::array<uint8_t, 32>& key) noexcept {
  return std::all_of(key.begin(), key.end(), [](uint8_t b) { return b == 0; });
}

}  // namespace

std::string_view audit_policy_mode_to_string(AuditPolicyMode mode) noexcept {
  switch (mode) {
    case AuditPolicyMode::Single:
      return "single";
    case AuditPolicyMode::AnyOfN:
      return "any_of_n";
    case AuditPolicyMode::AllOfN:
      return "all_of_n";
  }
  return "single";
}

std::optional<AuditPolicyMode> parse_audit_policy_mode(std::string_view value) noexcept {
  std::string lower;
  lower.reserve(value.size());
  for (const char ch : value) {
    lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
  }
  if (lower == "single") {
    return AuditPolicyMode::Single;
  }
  if (lower == "any_of_n" || lower == "any-of-n" || lower == "or" || lower == "1-of-n") {
    return AuditPolicyMode::AnyOfN;
  }
  if (lower == "all_of_n" || lower == "all-of-n" || lower == "and" || lower == "n-of-n") {
    return AuditPolicyMode::AllOfN;
  }
  return std::nullopt;
}

bool validate_audit_policy_config(const AuditPolicyConfig& config, std::string* error_out) {
  auto fail = [&](std::string msg) {
    if (error_out != nullptr) {
      *error_out = std::move(msg);
    }
    return false;
  };

  if (config.auditors.size() > kMaxAuditAuditors) {
    return fail("audit policy supports at most " + std::to_string(kMaxAuditAuditors) + " auditors");
  }
  switch (config.mode) {
    case AuditPolicyMode::Single:
      if (config.auditors.size() != 1) {
        return fail("single audit policy requires exactly 1 auditor");
      }
      break;
    case AuditPolicyMode::AnyOfN:
      if (config.auditors.empty()) {
        return fail("any_of_n audit policy requires at least 1 auditor");
      }
      break;
    case AuditPolicyMode::AllOfN:
      if (config.auditors.size() < 2) {
        return fail("all_of_n joint audit policy requires at least 2 distinct auditors");
      }
      break;
  }

  std::set<std::string> seen_ids;
  std::set<std::array<uint8_t, 32>> seen_keys;
  for (const auto& auditor : config.auditors) {
    if (!is_valid_auditor_id(auditor.auditor_id)) {
      return fail("invalid auditor_id '" + auditor.auditor_id +
                  "' (must be 1..64 ASCII [a-zA-Z0-9._-])");
    }
    if (!seen_ids.insert(auditor.auditor_id).second) {
      return fail("duplicate auditor_id '" + auditor.auditor_id + "'");
    }
    if (is_all_zero_key(auditor.public_key)) {
      return fail("auditor '" + auditor.auditor_id + "' has an all-zero X25519 public key");
    }
    if (!seen_keys.insert(auditor.public_key).second) {
      return fail("duplicate X25519 public key detected for auditor '" + auditor.auditor_id + "'");
    }
  }
  return true;
}

std::optional<AuditPolicyMode> inspect_envelope_audit_mode(
    const DualKeyEnvelope& envelope) noexcept {
  const auto header = parse_audit_blob_header(envelope.wrapped_dek_audit);
  if (!header.has_value()) {
    return std::nullopt;
  }
  return header->mode;
}

bool validate_audit_blob_against_policy(
    std::span<const uint8_t> wrapped_dek_audit,
    uint32_t envelope_audit_key_version,
    uint32_t expected_audit_key_version,
    const AuditPolicyConfig& active_policy,
    std::string* error_out) {
  auto fail = [&](std::string msg) {
    if (error_out != nullptr) *error_out = std::move(msg);
    return false;
  };

  if (envelope_audit_key_version != expected_audit_key_version) {
    return fail("audit_key_version mismatch (got " + std::to_string(envelope_audit_key_version) +
                ", expected " + std::to_string(expected_audit_key_version) + ")");
  }
  if (!validate_audit_policy_config(active_policy, error_out)) {
    return false;
  }
  const auto header = parse_audit_blob_header(wrapped_dek_audit);
  if (!header.has_value()) {
    return fail("malformed or truncated wrapped_dek_audit header");
  }
  if (header->mode != active_policy.mode) {
    return fail("wrapped_dek_audit mode '" +
                std::string(audit_policy_mode_to_string(header->mode)) +
                "' does not match active policy mode '" +
                std::string(audit_policy_mode_to_string(active_policy.mode)) + "'");
  }
  if (header->count != active_policy.auditors.size()) {
    return fail("wrapped_dek_audit slot count mismatch");
  }

  auto span_is_all_zero = [](std::span<const uint8_t> s) noexcept {
    return std::all_of(s.begin(), s.end(), [](uint8_t b) { return b == 0; });
  };

  if (header->mode == AuditPolicyMode::Single) {
    if (span_is_all_zero(wrapped_dek_audit.subspan(0, X25519KeyPair::kKeyBytes))) {
      return fail("single audit slot has all-zero ephemeral X25519 public key");
    }
    return true;
  }

  for (uint8_t i = 0; i < header->count; ++i) {
    const size_t entry_offset =
        kMultiAuditHeaderBytes + static_cast<size_t>(i) * kMultiAuditEntryBytes;
    const auto entry_key_id = wrapped_dek_audit.subspan(entry_offset, kAuditorKeyIdBytes);
    const auto expected_key_id = compute_auditor_key_id(active_policy.auditors[i].public_key);
    if (!std::equal(expected_key_id.begin(), expected_key_id.end(), entry_key_id.begin())) {
      return fail("wrapped_dek_audit slot " + std::to_string(i) +
                  " key_id does not match active auditor '" +
                  active_policy.auditors[i].auditor_id + "'");
    }
    const auto slot_eph = wrapped_dek_audit.subspan(
        entry_offset + kAuditorKeyIdBytes, X25519KeyPair::kKeyBytes);
    if (span_is_all_zero(slot_eph)) {
      return fail("wrapped_dek_audit slot " + std::to_string(i) +
                  " has all-zero ephemeral X25519 public key");
    }
  }
  return true;
}

std::optional<DualKeyEnvelope> seal_dual_key_envelope(
    const DualKeyEnvelopeContext& ctx,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> group_sender_wrap_key,
    std::span<const uint8_t> tak_x25519_public_key) {
  if (tak_x25519_public_key.size() != X25519KeyPair::kKeyBytes) {
    return std::nullopt;
  }
  AuditPolicyConfig single_cfg;
  single_cfg.mode = AuditPolicyMode::Single;
  AuditorPublicKey primary;
  primary.auditor_id = "primary";
  std::copy(tak_x25519_public_key.begin(), tak_x25519_public_key.end(), primary.public_key.begin());
  single_cfg.auditors.push_back(std::move(primary));
  return seal_dual_key_envelope(ctx, plaintext, group_sender_wrap_key, single_cfg);
}

std::optional<DualKeyEnvelope> seal_dual_key_envelope(
    const DualKeyEnvelopeContext& ctx,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> group_sender_wrap_key,
    const AuditPolicyConfig& audit_policy) {
  if (group_sender_wrap_key.size() != XChaCha20Poly1305Cipher::kKeyBytes ||
      !validate_audit_policy_config(audit_policy)) {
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

  // 4. Wrap DEK (or XOR DEK shares) according to the active audit policy mode.
  std::vector<uint8_t> wrapped_audit;
  if (audit_policy.mode == AuditPolicyMode::Single) {
    // Legacy v1 92-byte format for bit-for-bit backward compatibility.
    const auto info = build_v1_audit_wrap_info(ctx);
    auto slot = wrap_audit_slot(dek.span(), audit_policy.auditors[0].public_key, info, aad);
    if (!slot.has_value()) {
      return std::nullopt;
    }
    wrapped_audit.assign(slot->begin(), slot->end());
  } else {
    const uint8_t total_slots = static_cast<uint8_t>(audit_policy.auditors.size());
    wrapped_audit.reserve(kMultiAuditHeaderBytes +
                          static_cast<size_t>(total_slots) * kMultiAuditEntryBytes);
    wrapped_audit.insert(wrapped_audit.end(), kMultiAuditMagic.begin(), kMultiAuditMagic.end());
    wrapped_audit.push_back(kMultiAuditFormatVersion);
    wrapped_audit.push_back(static_cast<uint8_t>(audit_policy.mode));
    wrapped_audit.push_back(total_slots);

    // For AllOfN, prepare N XOR shares in zeroizing buffers so no master key ever exists.
    std::vector<SecureByteBuffer> xor_shares;
    if (audit_policy.mode == AuditPolicyMode::AllOfN) {
      xor_shares.reserve(total_slots);
      SecureByteBuffer final_share(kDekBytes);
      std::copy(dek.span().begin(), dek.span().end(), final_share.mutable_span().begin());
      for (uint8_t i = 0; i + 1 < total_slots; ++i) {
        SecureByteBuffer rand_share = SecureByteBuffer::random(kDekBytes);
        auto dst = final_share.mutable_span();
        const auto src = rand_share.span();
        for (size_t b = 0; b < kDekBytes; ++b) {
          dst[b] ^= src[b];
        }
        xor_shares.push_back(std::move(rand_share));
      }
      xor_shares.push_back(std::move(final_share));
    }

    for (uint8_t i = 0; i < total_slots; ++i) {
      const auto& auditor = audit_policy.auditors[i];
      const std::span<const uint8_t> secret_for_slot =
          (audit_policy.mode == AuditPolicyMode::AllOfN) ? xor_shares[i].span() : dek.span();
      const auto info = build_v2_audit_wrap_info(ctx, audit_policy.mode, i, total_slots);
      const auto slot_aad = build_v2_audit_slot_aad(ctx, audit_policy.mode, i, total_slots);
      auto slot = wrap_audit_slot(secret_for_slot, auditor.public_key, info, slot_aad);
      if (!slot.has_value()) {
        return std::nullopt;
      }
      const auto key_id = compute_auditor_key_id(auditor.public_key);
      wrapped_audit.insert(wrapped_audit.end(), key_id.begin(), key_id.end());
      wrapped_audit.insert(wrapped_audit.end(), slot->begin(), slot->end());
    }
  }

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

std::optional<AuditDecryptedShare> decrypt_audit_dek_share_offline(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    const SecureByteBuffer& tak_x25519_secret_key) {
  if (envelope.audit_key_version != ctx.audit_key_version ||
      tak_x25519_secret_key.size() != X25519KeyPair::kKeyBytes) {
    return std::nullopt;
  }

  const auto header = parse_audit_blob_header(envelope.wrapped_dek_audit);
  if (!header.has_value()) {
    return std::nullopt;
  }

  // Derive TAK_pub from TAK_priv to reconstruct the HKDF salt and key ID deterministically.
  std::array<uint8_t, X25519KeyPair::kKeyBytes> tak_pub{};
  if (crypto_scalarmult_base(tak_pub.data(), tak_x25519_secret_key.data()) != 0) {
    return std::nullopt;
  }

  if (header->mode == AuditPolicyMode::Single) {
    const auto info = build_v1_audit_wrap_info(ctx);
    const auto aad = build_envelope_aad(ctx);
    auto dek = unwrap_audit_slot(envelope.wrapped_dek_audit, tak_x25519_secret_key, tak_pub,
                                 info, aad);
    if (!dek.has_value()) {
      return std::nullopt;
    }
    AuditDecryptedShare share;
    share.slot_index = 0;
    share.total_slots = 1;
    share.mode = AuditPolicyMode::Single;
    share.share_bytes = std::move(*dek);
    return share;
  }

  // Match the 8-byte truncated SHA-256 key ID to locate this auditor's slot before attempting DH/GCM.
  const auto my_key_id = compute_auditor_key_id(tak_pub);
  const std::span<const uint8_t> blob = envelope.wrapped_dek_audit;
  for (uint8_t i = 0; i < header->count; ++i) {
    const size_t entry_offset = kMultiAuditHeaderBytes + static_cast<size_t>(i) * kMultiAuditEntryBytes;
    const auto entry_key_id = blob.subspan(entry_offset, kAuditorKeyIdBytes);
    if (!std::equal(my_key_id.begin(), my_key_id.end(), entry_key_id.begin())) {
      continue;
    }
    const auto slot_blob = blob.subspan(entry_offset + kAuditorKeyIdBytes, kAuditWrappedSlotBytes);
    const auto info = build_v2_audit_wrap_info(ctx, header->mode, i, header->count);
    const auto slot_aad = build_v2_audit_slot_aad(ctx, header->mode, i, header->count);
    auto unwrapped = unwrap_audit_slot(slot_blob, tak_x25519_secret_key, tak_pub, info, slot_aad);
    if (!unwrapped.has_value()) {
      continue;
    }
    AuditDecryptedShare share;
    share.slot_index = i;
    share.total_slots = header->count;
    share.mode = header->mode;
    share.share_bytes = std::move(*unwrapped);
    return share;
  }

  return std::nullopt;
}

std::optional<SecureByteBuffer> open_dual_key_envelope_from_audit_shares(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    std::span<const AuditDecryptedShare> shares) {
  if (envelope.audit_key_version != ctx.audit_key_version) {
    return std::nullopt;
  }

  const auto header = parse_audit_blob_header(envelope.wrapped_dek_audit);
  if (!header.has_value() || shares.empty()) {
    return std::nullopt;
  }

  const auto aad = build_envelope_aad(ctx);

  if (header->mode == AuditPolicyMode::Single || header->mode == AuditPolicyMode::AnyOfN) {
    for (const auto& share : shares) {
      if (share.mode != header->mode || share.total_slots != header->count ||
          share.slot_index >= header->count || share.share_bytes.size() != kDekBytes) {
        continue;
      }
      auto pt = XChaCha20Poly1305Cipher::decrypt(
          share.share_bytes.span(), envelope.content_nonce, envelope.ciphertext, aad);
      if (pt.has_value()) {
        return pt;
      }
    }
    return std::nullopt;
  }

  // AllOfN: require all N distinct slot shares (0 .. N-1) with no duplicates,
  // XOR-combining into a self-wiping SecureByteBuffer before decrypting content.
  if (shares.size() != header->count) {
    return std::nullopt;
  }
  std::vector<bool> seen(header->count, false);
  SecureByteBuffer reconstructed_dek(kDekBytes);
  auto dek_dst = reconstructed_dek.mutable_span();
  for (const auto& share : shares) {
    if (share.mode != AuditPolicyMode::AllOfN || share.total_slots != header->count ||
        share.slot_index >= header->count || share.share_bytes.size() != kDekBytes) {
      return std::nullopt;
    }
    if (seen[share.slot_index]) {
      return std::nullopt;
    }
    seen[share.slot_index] = true;
    const auto src = share.share_bytes.span();
    for (size_t b = 0; b < kDekBytes; ++b) {
      dek_dst[b] ^= src[b];
    }
  }

  return XChaCha20Poly1305Cipher::decrypt(
      reconstructed_dek.span(), envelope.content_nonce, envelope.ciphertext, aad);
}

std::optional<SecureByteBuffer> open_dual_key_envelope_for_audit(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    const SecureByteBuffer& tak_x25519_secret_key) {
  auto share = decrypt_audit_dek_share_offline(ctx, envelope, tak_x25519_secret_key);
  if (!share.has_value()) {
    return std::nullopt;
  }
  if (share->mode == AuditPolicyMode::AllOfN) {
    // Joint-control envelopes cannot be decrypted by a single auditor alone.
    return std::nullopt;
  }
  std::array<AuditDecryptedShare, 1> single_share{std::move(*share)};
  return open_dual_key_envelope_from_audit_shares(ctx, envelope, single_share);
}

std::optional<SecureByteBuffer> open_dual_key_envelope_for_multi_audit(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    std::span<const SecureByteBuffer> auditor_secret_keys) {
  const auto header = parse_audit_blob_header(envelope.wrapped_dek_audit);
  if (!header.has_value() || auditor_secret_keys.empty()) {
    return std::nullopt;
  }

  std::vector<AuditDecryptedShare> shares;
  shares.reserve(header->count);
  std::vector<bool> seen_slots(header->count, false);
  for (const auto& secret_key : auditor_secret_keys) {
    auto share = decrypt_audit_dek_share_offline(ctx, envelope, secret_key);
    if (!share.has_value() || share->slot_index >= header->count) {
      continue;
    }
    if (seen_slots[share->slot_index]) {
      continue;
    }
    seen_slots[share->slot_index] = true;
    shares.push_back(std::move(*share));
    if (header->mode != AuditPolicyMode::AllOfN) {
      break;
    }
  }

  return open_dual_key_envelope_from_audit_shares(ctx, envelope, shares);
}

}  // namespace teleneko::shared::crypto

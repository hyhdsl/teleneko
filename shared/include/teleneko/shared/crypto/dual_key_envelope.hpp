#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::shared::crypto {

// Track A dual-key envelope: encrypts plaintext with a fresh random 256-bit DEK,
// then wraps the DEK twice:
//   1. wrapped_dek_group: XChaCha20-Poly1305 under the chat's epoch sender wrap key.
//   2. wrapped_dek_audit: X25519 ephemeral-static + HKDF-SHA256 + AES-256-GCM under
//      the Tenant Audit Public Key (TAK_pub). TAK_priv is strictly offline.
struct DualKeyEnvelope {
  std::vector<uint8_t> ciphertext;
  std::array<uint8_t, 24> content_nonce{};
  std::vector<uint8_t> wrapped_dek_group;
  std::array<uint8_t, 24> group_wrap_nonce{};
  // Format: eph_x25519_pk(32) || iv(12) || aes256gcm_ct(32) || tag(16) = 92 bytes
  std::vector<uint8_t> wrapped_dek_audit;
  uint32_t audit_key_version = 1;
};

struct DualKeyEnvelopeContext {
  std::string chat_id;     // c_<uuidv7>
  std::string message_id;  // m_<uuidv7>
  uint64_t epoch = 1;
  uint32_t audit_key_version = 1;
};

// Seals plaintext into a DualKeyEnvelope and derives optional per-attachment file DEK seed.
std::optional<DualKeyEnvelope> seal_dual_key_envelope(
    const DualKeyEnvelopeContext& ctx,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> group_sender_wrap_key,
    std::span<const uint8_t> tak_x25519_public_key);

// Opens a DualKeyEnvelope using the chat's epoch sender wrap key (normal Track A participant).
std::optional<SecureByteBuffer> open_dual_key_envelope_as_member(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    std::span<const uint8_t> group_sender_wrap_key);

// Opens a DualKeyEnvelope offline using the Tenant Audit Private Key (TAK_priv).
std::optional<SecureByteBuffer> open_dual_key_envelope_for_audit(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    const SecureByteBuffer& tak_x25519_secret_key);

}  // namespace teleneko::shared::crypto

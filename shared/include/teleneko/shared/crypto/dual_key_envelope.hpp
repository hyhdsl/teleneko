/**
 * @file dual_key_envelope.hpp
 * @brief Track A dual-key envelope encryption supporting normal participant decryption and offline audit.
 *
 * Every Track A message is encrypted once under a fresh random 256-bit Data Encryption Key (DEK)
 * using XChaCha20-Poly1305, and the DEK is wrapped twice under the same canonical AAD
 * (`chat_id`, `message_id`, `epoch`, `audit_key_version`):
 * 1. `wrapped_dek_group`: XChaCha20-Poly1305 under the chat's current epoch sender wrap key.
 * 2. `wrapped_dek_audit`: Hybrid X25519 ephemeral-static + HKDF-SHA256 + AES-256-GCM under the
 *    Tenant Audit Public Key (`TAK_pub`).
 *
 * Security invariant: The corresponding private key (`TAK_priv`) is held strictly offline
 * outside the live server process; normal server nodes can never decrypt Track A payloads.
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::shared::crypto {

/**
 * @brief Serialized Track A dual-key encrypted message envelope.
 */
struct DualKeyEnvelope {
  /// XChaCha20-Poly1305 ciphertext and 16-byte tag of the message payload under the random DEK.
  std::vector<uint8_t> ciphertext;
  /// 24-byte random nonce used to encrypt @ref ciphertext under the DEK.
  std::array<uint8_t, 24> content_nonce{};
  /// 48-byte XChaCha20-Poly1305 ciphertext (`dek(32) || tag(16)`) wrapped under the epoch key.
  std::vector<uint8_t> wrapped_dek_group;
  /// 24-byte random nonce used to wrap the DEK into @ref wrapped_dek_group.
  std::array<uint8_t, 24> group_wrap_nonce{};
  /// Fixed 92-byte offline audit wrap: `eph_x25519_pk(32) || iv(12) || aes256gcm_ct(32) || tag(16)`.
  std::vector<uint8_t> wrapped_dek_audit;
  /// Version identifier of the Tenant Audit Key (`TAK_pub`) used to construct @ref wrapped_dek_audit.
  uint32_t audit_key_version = 1;
};

/**
 * @brief Authenticated context metadata bound into both AAD and HKDF info for a DualKeyEnvelope.
 *
 * Binding all four fields prevents cross-chat, cross-message, cross-epoch, and key-version
 * substitution attacks.
 */
struct DualKeyEnvelopeContext {
  std::string chat_id;            ///< Track A chat identifier (`c_<uuidv7>`).
  std::string message_id;         ///< Track A message identifier (`m_<uuidv7>`).
  uint64_t epoch = 1;             ///< Monotonic chat key epoch number.
  uint32_t audit_key_version = 1; ///< Tenant Audit Key (`TAK`) version number.
};

/**
 * @brief Seals @p plaintext into a Track A DualKeyEnvelope.
 *
 * Generates a fresh 256-bit DEK (automatically zeroized on return), encrypts @p plaintext,
 * wraps the DEK for chat members under @p group_sender_wrap_key, and wraps the DEK for offline
 * audit under @p tak_x25519_public_key.
 *
 * @param ctx Canonical context fields bound into AEAD AAD and audit HKDF info.
 * @param plaintext Message plaintext bytes to protect.
 * @param group_sender_wrap_key 32-byte Track A epoch wrap key shared by current chat devices.
 * @param tak_x25519_public_key 32-byte X25519 Tenant Audit Public Key (`TAK_pub`).
 * @return Populated DualKeyEnvelope on success, or `std::nullopt` on invalid key sizes or
 *         cryptographic failure.
 */
std::optional<DualKeyEnvelope> seal_dual_key_envelope(
    const DualKeyEnvelopeContext& ctx,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> group_sender_wrap_key,
    std::span<const uint8_t> tak_x25519_public_key);

/**
 * @brief Opens a DualKeyEnvelope as a normal Track A chat participant.
 *
 * Unwraps the DEK from `envelope.wrapped_dek_group` using @p group_sender_wrap_key and
 * decrypts `envelope.ciphertext`, verifying canonical AAD at both layers.
 *
 * @param ctx Expected envelope context (must match `audit_key_version` and all AAD fields).
 * @param envelope Received DualKeyEnvelope to decrypt.
 * @param group_sender_wrap_key 32-byte Track A epoch wrap key for `ctx.epoch`.
 * @return Decrypted plaintext in a SecureByteBuffer, or `std::nullopt` on authentication failure.
 */
std::optional<SecureByteBuffer> open_dual_key_envelope_as_member(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    std::span<const uint8_t> group_sender_wrap_key);

/**
 * @brief Opens a DualKeyEnvelope offline using the Tenant Audit Private Key (`TAK_priv`).
 *
 * Recomputes `TAK_pub` from @p tak_x25519_secret_key, completes ephemeral-static X25519 with
 * the embedded `eph_x25519_pk`, derives the AES-256-GCM wrap key via HKDF-SHA256, unwraps
 * the DEK, and decrypts `envelope.ciphertext`.
 *
 * @param ctx Expected envelope context (must match `audit_key_version` and all AAD fields).
 * @param envelope Persisted DualKeyEnvelope retrieved during authorized audit review.
 * @param tak_x25519_secret_key 32-byte offline X25519 Tenant Audit Private Key (`TAK_priv`).
 * @return Decrypted plaintext in a SecureByteBuffer, or `std::nullopt` on authentication failure.
 */
std::optional<SecureByteBuffer> open_dual_key_envelope_for_audit(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    const SecureByteBuffer& tak_x25519_secret_key);

}  // namespace teleneko::shared::crypto

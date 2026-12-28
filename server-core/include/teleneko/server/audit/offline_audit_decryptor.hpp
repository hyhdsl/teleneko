/**
 * @file offline_audit_decryptor.hpp
 * @brief Offline decryption utility for Track A retained audit messages.
 *
 * Implements X25519 + HKDF-SHA256 + XChaCha20-Poly1305 decryption of Track A
 * `RetainedMessageRecord` envelopes using the offline Tenant Audit Private Key
 * (`TAK_priv`). Runtime servers hold only `TAK_pub` and never invoke this routine
 * with a live production private key.
 */
#pragma once

#include <optional>

#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::server::audit {

/**
 * @brief Decrypts a Track A retained message envelope offline using `TAK_priv`.
 *
 * Reconstructs the exact canonical AEAD associated data (AAD) bound during
 * retention sealing (`chat_id`, `message_id`, `sender_id`, `created_at_ms`),
 * performs X25519 key agreement against the ephemeral public key stored in
 * @p retained, derives the per-record AEAD key via HKDF-SHA256, and decrypts
 * and authenticates the ciphertext with XChaCha20-Poly1305.
 *
 * @security Never invoke with a live production `TAK_priv` on an online runtime server.
 *           Returned plaintext is stored in a `SecureByteBuffer` that zeroizes on destruction.
 *
 * @param retained               Encrypted Track A retained message record from storage/review API.
 * @param tak_x25519_secret_key  32-byte offline Tenant Audit X25519 private key (`TAK_priv`).
 * @return Decrypted plaintext in a zeroizing buffer on success, or `std::nullopt` if
 *         key sizes are invalid or AEAD authentication fails.
 */
std::optional<shared::crypto::SecureByteBuffer> decrypt_retained_message_offline(
    const storage::RetainedMessageRecord& retained,
    const shared::crypto::SecureByteBuffer& tak_x25519_secret_key);

}  // namespace teleneko::server::audit

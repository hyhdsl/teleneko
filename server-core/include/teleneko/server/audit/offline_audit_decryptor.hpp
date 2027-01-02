/**
 * @file offline_audit_decryptor.hpp
 * @brief Offline decryption utilities for Track A retained audit messages (single & multi-auditor).
 *
 * Architectural role:
 *   Provides the storage-to-crypto bridge for offline legal/compliance review of
 *   Track A retained envelopes (used by CLI audit tools and unit/integration tests).
 *   Supports legacy v1 `Single` envelopes as well as v2 multi-auditor fair audit policies:
 *   - `AnyOfN` (Model A, 1-of-N OR): Any single auditor decrypts independently offline.
 *   - `AllOfN` (Model B, N-of-N AND): Each auditor decrypts its own XOR DEK share on its
 *     air-gapped device via @ref decrypt_retained_audit_share_offline, and all N shares are
 *     combined via @ref decrypt_retained_message_from_shares_offline (zero master key).
 *
 *   Runtime servers hold only auditor public keys and never invoke these routines with live
 *   production private keys. Track B messages are never retained and never enter this path.
 *
 * Thread-safety:
 *   All functions are stateless and operate exclusively on caller-owned inputs; safe for
 *   concurrent invocation across threads.
 */
#pragma once

#include <optional>
#include <span>

#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::server::audit {

/**
 * @brief Decrypts a `Single` or `AnyOfN` Track A retained message envelope offline using one `TAK_priv`.
 *
 * Intentionally returns `std::nullopt` for `AllOfN` joint-control envelopes.
 *
 * @security Never invoke with a live production `TAK_priv` on an online runtime server.
 *           Returned plaintext is stored in a `SecureByteBuffer` that zeroizes on destruction.
 *
 * @param retained               Encrypted Track A retained message record from storage/review API.
 * @param tak_x25519_secret_key  32-byte offline Tenant Audit X25519 private key (`TAK_priv`).
 * @return Decrypted plaintext in a zeroizing buffer on success, or `std::nullopt` on failure.
 */
std::optional<shared::crypto::SecureByteBuffer> decrypt_retained_message_offline(
    const storage::RetainedMessageRecord& retained,
    const shared::crypto::SecureByteBuffer& tak_x25519_secret_key);

/**
 * @brief Decrypts a single auditor's DEK or XOR DEK share offline from a retained message.
 *
 * Intended for air-gapped per-party decryption in `AllOfN` joint-control audits (also works for
 * `Single` and `AnyOfN`).
 *
 * @param retained               Encrypted Track A retained message record.
 * @param tak_x25519_secret_key  32-byte offline X25519 private key belonging to one auditor.
 * @return Decrypted @ref shared::crypto::AuditDecryptedShare on success, or `std::nullopt`.
 */
std::optional<shared::crypto::AuditDecryptedShare> decrypt_retained_audit_share_offline(
    const storage::RetainedMessageRecord& retained,
    const shared::crypto::SecureByteBuffer& tak_x25519_secret_key);

/**
 * @brief Reconstructs the DEK from collected offline @ref shared::crypto::AuditDecryptedShare
 *        values and decrypts a retained Track A message.
 *
 * @param retained  Encrypted Track A retained message record.
 * @param shares    Collected offline shares (all N distinct slots required for `AllOfN`).
 * @return Decrypted plaintext in a zeroizing buffer on success, or `std::nullopt`.
 */
std::optional<shared::crypto::SecureByteBuffer> decrypt_retained_message_from_shares_offline(
    const storage::RetainedMessageRecord& retained,
    std::span<const shared::crypto::AuditDecryptedShare> shares);

/**
 * @brief Convenience offline decryptor accepting multiple auditor private keys (`Single`, `AnyOfN`, `AllOfN`).
 *
 * @param retained             Encrypted Track A retained message record.
 * @param auditor_secret_keys  Offline X25519 private keys supplied by participating auditors.
 * @return Decrypted plaintext in a zeroizing buffer on success, or `std::nullopt`.
 */
std::optional<shared::crypto::SecureByteBuffer> decrypt_retained_message_multi_offline(
    const storage::RetainedMessageRecord& retained,
    std::span<const shared::crypto::SecureByteBuffer> auditor_secret_keys);

}  // namespace teleneko::server::audit

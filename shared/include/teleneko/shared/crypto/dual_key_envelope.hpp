/**
 * @file dual_key_envelope.hpp
 * @brief Track A dual-key envelope encryption supporting normal participant decryption and
 *        single- or multi-auditor fair offline audit.
 *
 * Every Track A message is encrypted once under a fresh random 256-bit Data Encryption Key (DEK)
 * using XChaCha20-Poly1305, and the DEK is wrapped twice under the same canonical AAD
 * (`chat_id`, `message_id`, `epoch`, `audit_key_version`):
 * 1. `wrapped_dek_group`: XChaCha20-Poly1305 under the chat's current epoch sender wrap key.
 * 2. `wrapped_dek_audit`: Offline audit wrap supporting three policy modes:
 *    - `Single` (v1 legacy, 92 bytes): Hybrid X25519 ephemeral-static + HKDF-SHA256 + AES-256-GCM
 *      under a single Tenant Audit Public Key (`TAK_pub`).
 *    - `AnyOfN` (v2 multi-auditor Model A, 1-of-N OR): Each independent auditor's X25519 public key
 *      wraps the full 32-byte DEK in its own 100-byte slot; any single auditor can decrypt offline
 *      without trusting another party to hold or destroy a shared master key.
 *    - `AllOfN` (v2 multi-auditor Model B, N-of-N AND): The 32-byte DEK is split into N XOR shares
 *      (`S_0 .. S_{N-2}` random, `S_{N-1} = DEK ^ S_0 ^ ... ^ S_{N-2}`), and each share is wrapped
 *      under one auditor's independent X25519 public key; no master key ever exists and all N
 *      auditors must cooperate offline to reconstruct the DEK.
 *
 * Security invariant: All auditor private keys (`TAK_priv`) are held strictly offline outside the
 * live server process; normal server nodes can never decrypt Track A payloads.
 *
 * @note Thread-safety: All free functions in this header are stateless and thread-safe;
 *       ephemeral keys, DEKs, and XOR shares are scrubbed via SecureByteBuffer on scope exit.
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::shared::crypto {

/// Maximum number of independent offline auditors supported in a single multi-auditor policy.
inline constexpr size_t kMaxAuditAuditors = 16;

/**
 * @brief Offline audit key policy mode governing how `wrapped_dek_audit` is constructed and opened.
 */
enum class AuditPolicyMode : uint8_t {
  /// Single auditor (v1 wire format, 92-byte blob); 100% backward compatible with legacy messages.
  Single = 0,
  /// Model A (1-of-N OR): Each auditor wraps the full DEK; any single auditor may decrypt offline.
  AnyOfN = 1,
  /// Model B (N-of-N AND): DEK is XOR-split across all N auditors; all N must cooperate to decrypt.
  AllOfN = 2,
};

/**
 * @brief Converts an @ref AuditPolicyMode to its canonical lowercase wire/config string.
 * @param mode Audit policy mode enumerator.
 * @return `"single"`, `"any_of_n"`, or `"all_of_n"`.
 */
std::string_view audit_policy_mode_to_string(AuditPolicyMode mode) noexcept;

/**
 * @brief Parses a case-insensitive policy mode string (`"single"`, `"any_of_n"`, `"all_of_n"`).
 * @param value Wire or configuration policy mode string.
 * @return Parsed @ref AuditPolicyMode, or `std::nullopt` on unrecognized input.
 */
std::optional<AuditPolicyMode> parse_audit_policy_mode(std::string_view value) noexcept;

/**
 * @brief Public key descriptor for one independent offline auditor.
 */
struct AuditorPublicKey {
  /// Unique auditor identifier (1..64 ASCII `[a-zA-Z0-9._-]`, e.g., `"party-a"`, `"compliance"`).
  std::string auditor_id;
  /// 32-byte X25519 public key generated independently on that auditor's offline device.
  std::array<uint8_t, 32> public_key{};
};

/**
 * @brief Tenant-wide multi-auditor configuration distributed to clients for Track A sealing.
 */
struct AuditPolicyConfig {
  AuditPolicyMode mode = AuditPolicyMode::Single;  ///< Active sealing/decryption policy mode.
  std::vector<AuditorPublicKey> auditors;          ///< Ordered list of active auditor public keys.
};

/**
 * @brief Validates an @ref AuditPolicyConfig for structural and cryptographic invariants.
 *
 * Enforces:
 * - `Single`: exactly 1 auditor.
 * - `AnyOfN`: `1..kMaxAuditAuditors` auditors.
 * - `AllOfN`: `2..kMaxAuditAuditors` auditors (joint control requires at least 2 distinct parties).
 * - Every `auditor_id` is 1..64 ASCII `[a-zA-Z0-9._-]` and unique.
 * - Every `public_key` is non-zero and unique (preventing duplicate-key bypasses in `AllOfN`).
 *
 * @param config Configuration to validate.
 * @param error_out Optional human-readable diagnostic message populated on failure.
 * @return `true` if @p config is valid; `false` otherwise.
 */
bool validate_audit_policy_config(const AuditPolicyConfig& config,
                                  std::string* error_out = nullptr);

/**
 * @brief One auditor's independently decrypted DEK or XOR DEK share from an audit envelope.
 *
 * Produced offline on an individual auditor's air-gapped machine via
 * @ref decrypt_audit_dek_share_offline and combined via
 * @ref open_dual_key_envelope_from_audit_shares.
 */
struct AuditDecryptedShare {
  uint8_t slot_index = 0;                          ///< 0-based auditor slot index in the envelope.
  uint8_t total_slots = 0;                         ///< Total number of auditor slots in the envelope.
  AuditPolicyMode mode = AuditPolicyMode::Single;  ///< Envelope audit policy mode.
  SecureByteBuffer share_bytes;                    ///< 32-byte full DEK (`Single`/`AnyOfN`) or XOR share (`AllOfN`).
};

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
  /// Offline audit wrap blob:
  /// - v1 (`Single`): fixed 92 bytes (`eph_x25519_pk(32) || iv(12) || aes256gcm_ct(32) || tag(16)`).
  /// - v2 (`AnyOfN`/`AllOfN`): `"TNMA"(4) || ver(1)=2 || mode(1) || count(1) || N * [key_id(8) || slot_blob(92)]`.
  std::vector<uint8_t> wrapped_dek_audit;
  /// Version identifier of the Tenant Audit Key policy (`audit_key_version`) used to wrap this message.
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
 * @brief Inspects the audit wire format of @p envelope and returns its @ref AuditPolicyMode.
 *
 * @param envelope Envelope whose `wrapped_dek_audit` header/size should be validated.
 * @return Detected @ref AuditPolicyMode (`Single`, `AnyOfN`, or `AllOfN`), or `std::nullopt` if
 *         the blob is truncated or malformed.
 */
std::optional<AuditPolicyMode> inspect_envelope_audit_mode(
    const DualKeyEnvelope& envelope) noexcept;

/**
 * @brief Validates that a Track A message's `wrapped_dek_audit` and `audit_key_version`
 *        structurally conform to the tenant's active @ref AuditPolicyConfig.
 *
 * Enforced server-side during `send_message()` to prevent modified clients from silently
 * bypassing offline audit compliance by submitting empty, truncated, stale-version,
 * wrong-mode, or mismatched-auditor-key-ID audit blobs.
 *
 * @param wrapped_dek_audit Wire bytes from `DualKeyEnvelope::wrapped_dek_audit`.
 * @param envelope_audit_key_version Key version declared in the message envelope.
 * @param expected_audit_key_version Tenant's active `audit_key_version`.
 * @param active_policy Tenant's validated active single- or multi-auditor policy.
 * @param error_out Optional diagnostic reason populated on failure.
 * @return `true` if compliant; `false` otherwise.
 */
bool validate_audit_blob_against_policy(
    std::span<const uint8_t> wrapped_dek_audit,
    uint32_t envelope_audit_key_version,
    uint32_t expected_audit_key_version,
    const AuditPolicyConfig& active_policy,
    std::string* error_out = nullptr);

/**
 * @brief Seals @p plaintext into a Track A DualKeyEnvelope using a single `TAK_pub` (v1 format).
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
 * @brief Seals @p plaintext into a Track A DualKeyEnvelope under a multi-auditor policy.
 *
 * - `Single`: Produces the exact legacy 92-byte v1 `wrapped_dek_audit` blob.
 * - `AnyOfN`: Wraps the full 32-byte DEK independently for each auditor in `audit_policy.auditors`.
 * - `AllOfN`: Cryptographically splits the 32-byte DEK into `N` XOR shares (all intermediate shares
 *   wiped via `SecureByteBuffer`) and wraps each share under one auditor's X25519 public key.
 *
 * @param ctx Canonical context fields bound into AEAD AAD and per-slot audit HKDF info.
 * @param plaintext Message plaintext bytes to protect.
 * @param group_sender_wrap_key 32-byte Track A epoch wrap key shared by current chat devices.
 * @param audit_policy Validated single- or multi-auditor policy configuration.
 * @return Populated DualKeyEnvelope on success, or `std::nullopt` on invalid policy/keys or
 *         cryptographic failure.
 */
std::optional<DualKeyEnvelope> seal_dual_key_envelope(
    const DualKeyEnvelopeContext& ctx,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> group_sender_wrap_key,
    const AuditPolicyConfig& audit_policy);

/**
 * @brief Opens a DualKeyEnvelope as a normal Track A chat participant.
 *
 * Unwraps the DEK from `envelope.wrapped_dek_group` using @p group_sender_wrap_key and
 * decrypts `envelope.ciphertext`, verifying canonical AAD at both layers. Works identically
 * regardless of whether the audit section uses `Single`, `AnyOfN`, or `AllOfN`.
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
 * @brief Unwraps a single auditor's DEK (or XOR DEK share) offline using that auditor's `TAK_priv`.
 *
 * Supports v1 (`Single`) as well as v2 (`AnyOfN` and `AllOfN`) envelopes. For v2 envelopes,
 * matches the auditor's `SHA-256(TAK_pub)[0..8]` key ID against the embedded slots and verifies
 * per-slot domain-separated AAD (`mode`, `slot_index`, `total_slots`).
 *
 * @param ctx Expected envelope context (must match `audit_key_version` and all AAD fields).
 * @param envelope Persisted DualKeyEnvelope retrieved during authorized audit review.
 * @param tak_x25519_secret_key 32-byte offline X25519 private key belonging to one auditor.
 * @return Decrypted @ref AuditDecryptedShare on success, or `std::nullopt` if no matching slot
 *         authenticates.
 */
std::optional<AuditDecryptedShare> decrypt_audit_dek_share_offline(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    const SecureByteBuffer& tak_x25519_secret_key);

/**
 * @brief Reconstructs the DEK from collected offline @ref AuditDecryptedShare values and decrypts
 *        `envelope.ciphertext`.
 *
 * - For `Single` and `AnyOfN`: Any 1 valid decrypted share directly recovers the DEK.
 * - For `AllOfN`: Requires all `N` distinct `slot_index` shares (`0 .. N-1`, no duplicates),
 *   XOR-combines them into a zeroizing `SecureByteBuffer`, and authenticates/decrypts the payload.
 *
 * @param ctx Expected envelope context.
 * @param envelope Persisted DualKeyEnvelope to decrypt.
 * @param shares Offline decrypted shares contributed by the participating auditor(s).
 * @return Decrypted plaintext in a SecureByteBuffer, or `std::nullopt` if shares are incomplete,
 *         duplicated, mismatched, or AEAD authentication fails.
 */
std::optional<SecureByteBuffer> open_dual_key_envelope_from_audit_shares(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    std::span<const AuditDecryptedShare> shares);

/**
 * @brief Opens a `Single` or `AnyOfN` DualKeyEnvelope offline using one auditor's `TAK_priv`.
 *
 * Intentionally returns `std::nullopt` for `AllOfN` envelopes because a single auditor is
 * cryptographically prevented from decrypting a joint-control envelope alone.
 *
 * @param ctx Expected envelope context (must match `audit_key_version` and all AAD fields).
 * @param envelope Persisted DualKeyEnvelope retrieved during authorized audit review.
 * @param tak_x25519_secret_key 32-byte offline X25519 Tenant Audit Private Key (`TAK_priv`).
 * @return Decrypted plaintext in a SecureByteBuffer, or `std::nullopt` on authentication failure
 *         or if @p envelope requires `AllOfN` joint decryption.
 */
std::optional<SecureByteBuffer> open_dual_key_envelope_for_audit(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    const SecureByteBuffer& tak_x25519_secret_key);

/**
 * @brief Convenience helper that decrypts a `Single`, `AnyOfN`, or `AllOfN` envelope using a
 *        set of offline auditor private keys.
 *
 * Unwraps every matching slot across @p auditor_secret_keys, deduplicates by `slot_index`, and
 * delegates reconstruction and decryption to @ref open_dual_key_envelope_from_audit_shares.
 *
 * @param ctx Expected envelope context.
 * @param envelope Persisted DualKeyEnvelope to decrypt.
 * @param auditor_secret_keys Offline X25519 private keys supplied by participating auditors.
 * @return Decrypted plaintext in a SecureByteBuffer, or `std::nullopt` if required keys are
 *         missing or authentication fails.
 */
std::optional<SecureByteBuffer> open_dual_key_envelope_for_multi_audit(
    const DualKeyEnvelopeContext& ctx,
    const DualKeyEnvelope& envelope,
    std::span<const SecureByteBuffer> auditor_secret_keys);

}  // namespace teleneko::shared::crypto

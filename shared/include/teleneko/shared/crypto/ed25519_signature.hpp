/**
 * @file ed25519_signature.hpp
 * @brief Ed25519 detached digital signatures (libsodium) and canonical Track A/B signing preimages.
 *
 * Security invariant: Every signed payload MUST be serialized with CanonicalSerializer using
 * a unique domain-separation tag rather than signing raw Protobuf wire bytes.
 *
 * @note Thread-safety: All signing, verification, and canonical preimage functions are stateless
 *       and thread-safe once libsodium is initialized.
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

/**
 * @brief Ed25519 signing key pair backed by libsodium (`crypto_sign_ed25519_*`).
 *
 * The 64-byte libsodium secret key (`seed(32) || public_key(32)`) is stored in a
 * SecureByteBuffer so key material is automatically zeroized when destroyed.
 */
struct Ed25519KeyPair {
  static constexpr size_t kPublicKeyBytes = 32;  ///< 32-byte Ed25519 public key.
  static constexpr size_t kSecretKeyBytes = 64;  ///< 64-byte libsodium Ed25519 secret key.
  static constexpr size_t kSignatureBytes = 64;  ///< 64-byte detached Ed25519 signature.

  std::array<uint8_t, kPublicKeyBytes> public_key{}; ///< Public verification key.
  SecureByteBuffer secret_key;                       ///< Self-wiping 64-byte signing secret key.

  /**
   * @brief Generates a fresh random Ed25519 key pair using libsodium's CSPRNG.
   * @return Newly generated Ed25519KeyPair.
   * @throws std::runtime_error If libsodium fails to initialize.
   */
  static Ed25519KeyPair generate();

  /**
   * @brief Reconstructs an Ed25519KeyPair from a persisted 64-byte libsodium secret key.
   *
   * Extracts the embedded 32-byte public key via `crypto_sign_ed25519_sk_to_pk()`.
   *
   * @param secret_key 64-byte libsodium Ed25519 secret key (`kSecretKeyBytes`).
   * @return Reconstructed Ed25519KeyPair, or `std::nullopt` if @p secret_key has invalid size.
   */
  static std::optional<Ed25519KeyPair> from_secret_key(std::span<const uint8_t> secret_key);
};

/**
 * @brief Computes a 64-byte detached Ed25519 signature over @p message.
 * @param message Canonical preimage bytes to sign (may be empty).
 * @param secret_key 64-byte libsodium Ed25519 secret key (`kSecretKeyBytes`).
 * @return 64-byte detached signature on success, or `std::nullopt` if key length is invalid
 *         or libsodium reports an error.
 */
std::optional<std::array<uint8_t, Ed25519KeyPair::kSignatureBytes>> ed25519_sign(
    std::span<const uint8_t> message,
    const SecureByteBuffer& secret_key);

/**
 * @brief Verifies a 64-byte detached Ed25519 @p signature over @p message under @p public_key.
 * @param message Canonical preimage bytes that were signed.
 * @param signature 64-byte detached signature (`kSignatureBytes`).
 * @param public_key 32-byte Ed25519 public key (`kPublicKeyBytes`).
 * @return `true` if the signature is cryptographically valid, `false` otherwise.
 */
bool ed25519_verify(std::span<const uint8_t> message,
                    std::span<const uint8_t> signature,
                    std::span<const uint8_t> public_key) noexcept;

/**
 * @brief Builds the canonical signing preimage for Track A messages (`"teleneko.v1.track_a.msg"`).
 *
 * Binds sender identity, device identity, epoch, timestamp, both DEK wrappings, ciphertext,
 * audit key version, and lexicographically sorted media SHA-256 references so any tampering
 * with envelope fields or attachment lists invalidates the device signature.
 *
 * @param chat_id Track A chat identifier (`c_<uuidv7>`).
 * @param message_id Track A message identifier (`m_<uuidv7>`).
 * @param sender_id Principal identifier (`u_<uuidv7>` or `g_<uuidv7>`).
 * @param sender_device_id Signing device identifier (`d_<uuidv7>`).
 * @param epoch Chat key epoch number.
 * @param created_at_ms Message creation timestamp in Unix milliseconds.
 * @param ciphertext AEAD ciphertext + tag of message content.
 * @param content_nonce 24-byte content AEAD nonce.
 * @param wrapped_dek_group Group-wrapped DEK ciphertext + tag.
 * @param group_wrap_nonce 24-byte group DEK wrap nonce.
 * @param wrapped_dek_audit Offline audit-wrapped DEK blob (92-byte v1 or `"TNMA"` v2 multi-auditor container).
 * @param audit_key_version Tenant Audit Key (`TAK`) version.
 * @param media_sha256_refs Attached CAS media SHA-256 digests (sorted canonically before encoding).
 * @return Deterministic canonical byte vector ready for ed25519_sign() / ed25519_verify().
 */
std::vector<uint8_t> canonical_track_a_message_payload(
    std::string_view chat_id,
    std::string_view message_id,
    std::string_view sender_id,
    std::string_view sender_device_id,
    uint64_t epoch,
    int64_t created_at_ms,
    std::span<const uint8_t> ciphertext,
    std::span<const uint8_t> content_nonce,
    std::span<const uint8_t> wrapped_dek_group,
    std::span<const uint8_t> group_wrap_nonce,
    std::span<const uint8_t> wrapped_dek_audit,
    uint32_t audit_key_version,
    const std::vector<std::string>& media_sha256_refs);

/**
 * @brief Builds the canonical signing preimage for Track B SessionBindOffer
 *        (`"teleneko.v1.track_b.bind.offer"`).
 *
 * Authenticates the initiator's ephemeral X25519 handshake public key and binds it strictly
 * to the session ID, both user IDs, and both target device IDs to prevent UKS/MITM attacks.
 *
 * @param session_id Track B ephemeral session identifier (`s_<uuidv7>`).
 * @param initiator_user_id Initiating registered user (`u_<uuidv7>`).
 * @param initiator_device_id Initiating device (`d_<uuidv7>`).
 * @param peer_user_id Target registered user (`u_<uuidv7>`).
 * @param peer_device_id Target peer device (`d_<uuidv7>`).
 * @param ephemeral_x25519_pub Initiator's 32-byte ephemeral X25519 public key.
 * @param created_at_ms Offer creation timestamp in Unix milliseconds.
 * @return Deterministic canonical byte vector ready for ed25519_sign() / ed25519_verify().
 */
std::vector<uint8_t> canonical_track_b_bind_offer_payload(
    std::string_view session_id,
    std::string_view initiator_user_id,
    std::string_view initiator_device_id,
    std::string_view peer_user_id,
    std::string_view peer_device_id,
    std::span<const uint8_t> ephemeral_x25519_pub,
    int64_t created_at_ms);

/**
 * @brief Builds the canonical signing preimage for Track B SessionBindAccept
 *        (`"teleneko.v2.track_b.bind.accept"`).
 *
 * Authenticates the responder's ephemeral X25519 handshake public key and binds the
 * complete handshake transcript (both user/device identities AND the initiator's
 * ephemeral X25519 public key) to prevent server-side MitM key substitution.
 *
 * @param session_id Track B ephemeral session identifier (`s_<uuidv7>`).
 * @param initiator_user_id Initiating registered user (`u_<uuidv7>`).
 * @param initiator_device_id Initiating device (`d_<uuidv7>`).
 * @param initiator_ephemeral_x25519_pub Initiator's 32-byte ephemeral X25519 public key.
 * @param peer_user_id Responding registered user (`u_<uuidv7>`).
 * @param peer_device_id Responding device (`d_<uuidv7>`).
 * @param ephemeral_x25519_pub Responder's 32-byte ephemeral X25519 public key.
 * @param accepted_at_ms Acceptance timestamp in Unix milliseconds.
 * @return Deterministic canonical byte vector ready for ed25519_sign() / ed25519_verify().
 */
std::vector<uint8_t> canonical_track_b_bind_accept_payload(
    std::string_view session_id,
    std::string_view initiator_user_id,
    std::string_view initiator_device_id,
    std::span<const uint8_t> initiator_ephemeral_x25519_pub,
    std::string_view peer_user_id,
    std::string_view peer_device_id,
    std::span<const uint8_t> ephemeral_x25519_pub,
    int64_t accepted_at_ms);

/**
 * @brief Computes a symmetric, out-of-band verifiable 60-digit Safety Number (12 groups of 5 digits)
 *        for a 1:1 Track B device pair.
 *
 * Canonically orders both `(user_id, device_id, sign_ed25519_pub)` tuples so both endpoints
 * independently derive the exact same Safety Number. Comparing this value out-of-band detects
 * any server-side device directory key substitution (MitM).
 *
 * @param user_a     First user identifier (`u_<uuidv7>`).
 * @param device_a   First device identifier (`d_<uuidv7>`).
 * @param sign_pub_a First device's 32-byte Ed25519 public key.
 * @param user_b     Second user identifier (`u_<uuidv7>`).
 * @param device_b   Second device identifier (`d_<uuidv7>`).
 * @param sign_pub_b Second device's 32-byte Ed25519 public key.
 * @return Space-separated 60-digit Safety Number string, or empty string if a public key size is invalid.
 */
std::string compute_track_b_safety_number(
    std::string_view user_a,
    std::string_view device_a,
    std::span<const uint8_t> sign_pub_a,
    std::string_view user_b,
    std::string_view device_b,
    std::span<const uint8_t> sign_pub_b);

/**
 * @brief Builds the canonical signing preimage for same-account device cross-signature
 *        endorsement (`"teleneko.v1.device.endorse"`, `KEY-2`).
 *
 * Allows an already-trusted active device (`endorser_device_id`) to cryptographically vouch
 * for a newly enrolled own device (`target_device_id`) and its Ed25519 + X25519 public keys,
 * enabling peers to distinguish legitimate new devices from server-injected ghost devices.
 *
 * @param user_id                 Shared owner account identifier (`u_<uuidv7>`).
 * @param endorser_device_id      Existing trusted device identifier (`d_<uuidv7>`) signing the endorsement.
 * @param target_device_id        Newly enrolled own device identifier (`d_<uuidv7>`) being endorsed.
 * @param target_sign_ed25519_pub Target device's 32-byte Ed25519 signing public key.
 * @param target_dh_x25519_pub    Target device's 32-byte X25519 key-agreement public key.
 * @param endorsed_at_ms          UTC epoch millisecond timestamp of endorsement creation.
 * @return Deterministic canonical byte vector ready for ed25519_sign() / ed25519_verify().
 */
std::vector<uint8_t> canonical_device_endorsement_payload(
    std::string_view user_id,
    std::string_view endorser_device_id,
    std::string_view target_device_id,
    std::span<const uint8_t> target_sign_ed25519_pub,
    std::span<const uint8_t> target_dh_x25519_pub,
    int64_t endorsed_at_ms);

}  // namespace teleneko::shared::crypto

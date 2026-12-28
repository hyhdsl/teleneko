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

// Ed25519 digital signature wrapper (libsodium).
// All signed payloads MUST be produced by CanonicalSerializer.
struct Ed25519KeyPair {
  static constexpr size_t kPublicKeyBytes = 32;
  static constexpr size_t kSecretKeyBytes = 64;
  static constexpr size_t kSignatureBytes = 64;

  std::array<uint8_t, kPublicKeyBytes> public_key{};
  SecureByteBuffer secret_key;

  static Ed25519KeyPair generate();
};

std::optional<std::array<uint8_t, Ed25519KeyPair::kSignatureBytes>> ed25519_sign(
    std::span<const uint8_t> message,
    const SecureByteBuffer& secret_key);

bool ed25519_verify(std::span<const uint8_t> message,
                    std::span<const uint8_t> signature,
                    std::span<const uint8_t> public_key) noexcept;

// Canonical signing preimage for Track A messages ("teleneko.v1.track_a.msg").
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

// Canonical signing preimage for Track B SessionBindOffer ("teleneko.v1.track_b.bind.offer").
std::vector<uint8_t> canonical_track_b_bind_offer_payload(
    std::string_view session_id,
    std::string_view initiator_user_id,
    std::string_view initiator_device_id,
    std::string_view peer_user_id,
    std::string_view peer_device_id,
    std::span<const uint8_t> ephemeral_x25519_pub,
    int64_t created_at_ms);

// Canonical signing preimage for Track B SessionBindAccept ("teleneko.v1.track_b.bind.accept").
std::vector<uint8_t> canonical_track_b_bind_accept_payload(
    std::string_view session_id,
    std::string_view peer_user_id,
    std::string_view peer_device_id,
    std::span<const uint8_t> ephemeral_x25519_pub,
    int64_t accepted_at_ms);

}  // namespace teleneko::shared::crypto

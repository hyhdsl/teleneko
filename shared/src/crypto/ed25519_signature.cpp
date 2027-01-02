/**
 * @file ed25519_signature.cpp
 * @brief Implementation of libsodium Ed25519 signing/verification and canonical Track A/B preimages.
 *
 * Domain-separated transcripts constructed here:
 * - `"teleneko.v1.track_a.msg"`         : Track A message envelope + sorted CAS media refs.
 * - `"teleneko.v1.track_b.bind.offer"`  : Track B initiator ephemeral X25519 binding.
 * - `"teleneko.v2.track_b.bind.accept"` : Track B responder full-transcript binding (anti-MitM).
 * - `"teleneko.v1.track_b.safety_*"`    : Order-independent 60-digit Track B Safety Number.
 * - `"teleneko.v1.device.endorse"`      : KEY-2 same-account device cross-signature endorsement.
 *
 * Secret-key zeroization: All Ed25519 64-byte secret keys reside inside `SecureByteBuffer`.
 */

#include "teleneko/shared/crypto/ed25519_signature.hpp"

#include <sodium.h>

#include <cstdio>
#include <stdexcept>

#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::shared::crypto {

namespace {

/**
 * @brief Thread-safe one-time initialization of libsodium.
 */
void ensure_sodium() {
  static const bool kReady = []() {
    if (sodium_init() < 0) {
      throw std::runtime_error("libsodium initialization failed");
    }
    return true;
  }();
  (void)kReady;
}

}  // namespace

Ed25519KeyPair Ed25519KeyPair::generate() {
  ensure_sodium();
  Ed25519KeyPair kp;
  kp.secret_key = SecureByteBuffer(kSecretKeyBytes);
  crypto_sign_ed25519_keypair(kp.public_key.data(), kp.secret_key.data());
  return kp;
}

std::optional<Ed25519KeyPair> Ed25519KeyPair::from_secret_key(
    std::span<const uint8_t> secret_key) {
  ensure_sodium();
  if (secret_key.size() != kSecretKeyBytes) {
    return std::nullopt;
  }
  Ed25519KeyPair kp;
  kp.secret_key = SecureByteBuffer(secret_key);
  if (crypto_sign_ed25519_sk_to_pk(kp.public_key.data(), kp.secret_key.data()) != 0) {
    return std::nullopt;
  }
  return kp;
}

std::optional<std::array<uint8_t, Ed25519KeyPair::kSignatureBytes>> ed25519_sign(
    std::span<const uint8_t> message,
    const SecureByteBuffer& secret_key) {
  ensure_sodium();
  if (secret_key.size() != Ed25519KeyPair::kSecretKeyBytes) {
    return std::nullopt;
  }

  std::array<uint8_t, Ed25519KeyPair::kSignatureBytes> sig{};
  unsigned long long sig_len = 0;
  const int rc = crypto_sign_ed25519_detached(
      sig.data(),
      &sig_len,
      message.empty() ? nullptr : message.data(),
      message.size(),
      secret_key.data());
  if (rc != 0 || sig_len != Ed25519KeyPair::kSignatureBytes) {
    return std::nullopt;
  }
  return sig;
}

bool ed25519_verify(std::span<const uint8_t> message,
                    std::span<const uint8_t> signature,
                    std::span<const uint8_t> public_key) noexcept {
  if (signature.size() != Ed25519KeyPair::kSignatureBytes ||
      public_key.size() != Ed25519KeyPair::kPublicKeyBytes) {
    return false;
  }
  return crypto_sign_ed25519_verify_detached(
             signature.data(),
             message.empty() ? nullptr : message.data(),
             message.size(),
             public_key.data()) == 0;
}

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
    const std::vector<std::string>& media_sha256_refs) {
  protocol::CanonicalSerializer ser("teleneko.v1.track_a.msg");
  ser.write_string(chat_id);
  ser.write_string(message_id);
  ser.write_string(sender_id);
  ser.write_string(sender_device_id);
  ser.write_u64(epoch);
  ser.write_i64(created_at_ms);
  ser.write_bytes(ciphertext);
  ser.write_bytes(content_nonce);
  ser.write_bytes(wrapped_dek_group);
  ser.write_bytes(group_wrap_nonce);
  ser.write_bytes(wrapped_dek_audit);
  ser.write_u32(audit_key_version);
  ser.write_sorted_string_list(media_sha256_refs);
  return ser.bytes();
}

std::vector<uint8_t> canonical_track_b_bind_offer_payload(
    std::string_view session_id,
    std::string_view initiator_user_id,
    std::string_view initiator_device_id,
    std::string_view peer_user_id,
    std::string_view peer_device_id,
    std::span<const uint8_t> ephemeral_x25519_pub,
    int64_t created_at_ms) {
  protocol::CanonicalSerializer ser("teleneko.v1.track_b.bind.offer");
  ser.write_string(session_id);
  ser.write_string(initiator_user_id);
  ser.write_string(initiator_device_id);
  ser.write_string(peer_user_id);
  ser.write_string(peer_device_id);
  ser.write_bytes(ephemeral_x25519_pub);
  ser.write_i64(created_at_ms);
  return ser.bytes();
}

std::vector<uint8_t> canonical_track_b_bind_accept_payload(
    std::string_view session_id,
    std::string_view initiator_user_id,
    std::string_view initiator_device_id,
    std::span<const uint8_t> initiator_ephemeral_x25519_pub,
    std::string_view peer_user_id,
    std::string_view peer_device_id,
    std::span<const uint8_t> ephemeral_x25519_pub,
    int64_t accepted_at_ms) {
  protocol::CanonicalSerializer ser("teleneko.v2.track_b.bind.accept");
  ser.write_string(session_id);
  ser.write_string(initiator_user_id);
  ser.write_string(initiator_device_id);
  ser.write_bytes(initiator_ephemeral_x25519_pub);
  ser.write_string(peer_user_id);
  ser.write_string(peer_device_id);
  ser.write_bytes(ephemeral_x25519_pub);
  ser.write_i64(accepted_at_ms);
  return ser.bytes();
}

std::string compute_track_b_safety_number(
    std::string_view user_a,
    std::string_view device_a,
    std::span<const uint8_t> sign_pub_a,
    std::string_view user_b,
    std::string_view device_b,
    std::span<const uint8_t> sign_pub_b) {
  auto encode_endpoint = [](std::string_view uid, std::string_view did,
                            std::span<const uint8_t> pub) {
    protocol::CanonicalSerializer s("teleneko.v1.track_b.safety_endpoint");
    s.write_string(uid);
    s.write_string(did);
    s.write_bytes(pub);
    return s.bytes();
  };
  auto ep1 = encode_endpoint(user_a, device_a, sign_pub_a);
  auto ep2 = encode_endpoint(user_b, device_b, sign_pub_b);
  // Canonical lexicographic ordering guarantees symmetry: safety_number(A, B) == safety_number(B, A).
  if (ep2 < ep1) {
    std::swap(ep1, ep2);
  }

  // Derive 60 decimal digits (12 groups of 5) via two domain-separated SHA-256 passes.
  protocol::CanonicalSerializer d1("teleneko.v1.track_b.safety_number.1");
  d1.write_bytes(ep1);
  d1.write_bytes(ep2);
  const auto h1 = sha256_digest(d1.span());

  protocol::CanonicalSerializer d2("teleneko.v1.track_b.safety_number.2");
  d2.write_bytes(ep1);
  d2.write_bytes(ep2);
  const auto h2 = sha256_digest(d2.span());

  // Stitch 60 bytes (32 from h1 + first 28 from h2), then fold each 5-byte big-endian chunk mod 10^5.
  std::array<uint8_t, 60> raw{};
  std::copy(h1.begin(), h1.end(), raw.begin());
  std::copy(h2.begin(), h2.begin() + 28, raw.begin() + 32);

  std::string out;
  out.reserve(71);
  for (size_t g = 0; g < 12; ++g) {
    if (g > 0) out.push_back(' ');
    uint64_t val = 0;
    for (size_t k = 0; k < 5; ++k) {
      val = (val << 8U) | raw[g * 5U + k];
    }
    char chunk[8]{};
    std::snprintf(chunk, sizeof(chunk), "%05u", static_cast<unsigned>(val % 100000ULL));
    out.append(chunk, 5);
  }
  return out;
}

std::vector<uint8_t> canonical_device_endorsement_payload(
    std::string_view user_id,
    std::string_view endorser_device_id,
    std::string_view target_device_id,
    std::span<const uint8_t> target_sign_ed25519_pub,
    std::span<const uint8_t> target_dh_x25519_pub,
    int64_t endorsed_at_ms) {
  protocol::CanonicalSerializer ser("teleneko.v1.device.endorse");
  ser.write_string(user_id);
  ser.write_string(endorser_device_id);
  ser.write_string(target_device_id);
  ser.write_bytes(target_sign_ed25519_pub);
  ser.write_bytes(target_dh_x25519_pub);
  ser.write_i64(endorsed_at_ms);
  return ser.bytes();
}

}  // namespace teleneko::shared::crypto

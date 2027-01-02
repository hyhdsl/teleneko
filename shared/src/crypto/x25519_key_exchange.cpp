/**
 * @file x25519_key_exchange.cpp
 * @brief Implementation of X25519 key agreement (libsodium), HKDF-SHA256, and SHA-256 (OpenSSL 3.x).
 *
 * Security & zeroization invariants:
 * - X25519 scalar multiplication delegates to libsodium `crypto_scalarmult`, which rejects
 *   low-order Curve25519 points yielding an all-zero shared point and wipes `shared` on failure.
 * - HKDF-SHA256 uses OpenSSL 3.x `EVP_KDF` behind RAII deleters, enforces the RFC 5869
 *   `255 * 32` byte expansion ceiling, and scrubs `out` if derivation fails.
 * - Track B root-key derivation binds both ephemeral X25519 public keys in a 64-byte HKDF salt
 *   and all session/endpoint identifiers in `Canonical("teleneko.v2.track_b.root", ...)`.
 */

#include "teleneko/shared/crypto/x25519_key_exchange.hpp"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <sodium.h>

#include <algorithm>
#include <memory>
#include <stdexcept>

#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::shared::crypto {

namespace {

constexpr char kHexDigits[] = "0123456789abcdef";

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

/// @brief RAII deleter for OpenSSL `EVP_KDF` algorithm objects.
struct EvpKdfDeleter {
  void operator()(EVP_KDF* p) const noexcept { EVP_KDF_free(p); }
};
/// @brief RAII deleter for OpenSSL `EVP_KDF_CTX` derivation contexts.
struct EvpKdfCtxDeleter {
  void operator()(EVP_KDF_CTX* p) const noexcept { EVP_KDF_CTX_free(p); }
};

}  // namespace

X25519KeyPair X25519KeyPair::generate() {
  ensure_sodium();
  X25519KeyPair kp;
  kp.secret_key = SecureByteBuffer(kKeyBytes);
  crypto_box_keypair(kp.public_key.data(), kp.secret_key.data());
  return kp;
}

std::optional<X25519KeyPair> X25519KeyPair::from_secret_key(std::span<const uint8_t> secret_key) {
  ensure_sodium();
  if (secret_key.size() != kKeyBytes) {
    return std::nullopt;
  }
  X25519KeyPair kp;
  kp.secret_key = SecureByteBuffer(secret_key);
  if (crypto_scalarmult_base(kp.public_key.data(), kp.secret_key.data()) != 0) {
    return std::nullopt;
  }
  return kp;
}

std::optional<SecureByteBuffer> x25519_shared_secret(
    const SecureByteBuffer& own_secret_key,
    std::span<const uint8_t> peer_public_key) {
  ensure_sodium();
  if (own_secret_key.size() != X25519KeyPair::kKeyBytes ||
      peer_public_key.size() != X25519KeyPair::kKeyBytes) {
    return std::nullopt;
  }

  SecureByteBuffer shared(X25519KeyPair::kKeyBytes);
  // crypto_scalarmult returns -1 if the resulting shared secret is all-zero (low-order point).
  if (crypto_scalarmult(shared.data(), own_secret_key.data(), peer_public_key.data()) != 0) {
    shared.wipe();
    return std::nullopt;
  }
  return shared;
}

std::optional<SecureByteBuffer> hkdf_sha256(
    std::span<const uint8_t> ikm,
    std::span<const uint8_t> salt,
    std::span<const uint8_t> info,
    size_t output_len) {
  // RFC 5869 Section 2.3 caps HKDF-Expand output at 255 * HashLen (255 * 32 = 8160 bytes).
  if (output_len == 0 || output_len > 255 * 32) {
    return std::nullopt;
  }

  std::unique_ptr<EVP_KDF, EvpKdfDeleter> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
  if (!kdf) {
    return std::nullopt;
  }
  std::unique_ptr<EVP_KDF_CTX, EvpKdfCtxDeleter> ctx(EVP_KDF_CTX_new(kdf.get()));
  if (!ctx) {
    return std::nullopt;
  }

  char digest_name[] = "SHA256";
  OSSL_PARAM params[5];
  size_t idx = 0;
  params[idx++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0);
  params[idx++] = OSSL_PARAM_construct_octet_string(
      OSSL_KDF_PARAM_KEY, const_cast<uint8_t*>(ikm.data()), ikm.size());
  if (!salt.empty()) {
    params[idx++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_SALT, const_cast<uint8_t*>(salt.data()), salt.size());
  }
  if (!info.empty()) {
    params[idx++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_INFO, const_cast<uint8_t*>(info.data()), info.size());
  }
  params[idx] = OSSL_PARAM_construct_end();

  SecureByteBuffer out(output_len);
  if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), params) != 1) {
    // Zeroize partial derived key material on OpenSSL KDF error.
    out.wipe();
    return std::nullopt;
  }
  return out;
}

std::array<uint8_t, 32> sha256_digest(std::span<const uint8_t> data) {
  std::array<uint8_t, 32> out{};
  unsigned int out_len = 0;
  if (EVP_Digest(data.empty() ? nullptr : data.data(),
                 data.size(),
                 out.data(),
                 &out_len,
                 EVP_sha256(),
                 nullptr) != 1 ||
      out_len != 32) {
    throw std::runtime_error("OpenSSL EVP_Digest(SHA-256) failed");
  }
  return out;
}

std::string sha256_hex(std::span<const uint8_t> data) {
  const auto digest = sha256_digest(data);
  std::string hex;
  hex.reserve(64);
  for (uint8_t b : digest) {
    hex.push_back(kHexDigits[(b >> 4U) & 0x0FU]);
    hex.push_back(kHexDigits[b & 0x0FU]);
  }
  return hex;
}

std::optional<SecureByteBuffer> derive_track_b_transcript_root_key(
    std::span<const uint8_t> shared_dh_secret,
    std::string_view session_id,
    std::string_view initiator_user_id,
    std::string_view initiator_device_id,
    std::span<const uint8_t> initiator_ephemeral_pub,
    std::string_view peer_user_id,
    std::string_view peer_device_id,
    std::span<const uint8_t> peer_ephemeral_pub) {
  if (shared_dh_secret.size() != X25519KeyPair::kKeyBytes ||
      initiator_ephemeral_pub.size() != X25519KeyPair::kKeyBytes ||
      peer_ephemeral_pub.size() != X25519KeyPair::kKeyBytes ||
      session_id.empty()) {
    return std::nullopt;
  }
  // Contributory 64-byte salt binds both sides' ephemeral public keys against UKS/MitM.
  std::array<uint8_t, 64> salt{};
  std::copy(initiator_ephemeral_pub.begin(), initiator_ephemeral_pub.end(), salt.begin());
  std::copy(peer_ephemeral_pub.begin(), peer_ephemeral_pub.end(), salt.begin() + 32);

  // Domain-separated canonical transcript info isolates Track B sessions and device endpoints.
  protocol::CanonicalSerializer info("teleneko.v2.track_b.root");
  info.write_string(session_id);
  info.write_string(initiator_user_id);
  info.write_string(initiator_device_id);
  info.write_string(peer_user_id);
  info.write_string(peer_device_id);
  return hkdf_sha256(shared_dh_secret, salt, info.span(), 32U);
}

}  // namespace teleneko::shared::crypto

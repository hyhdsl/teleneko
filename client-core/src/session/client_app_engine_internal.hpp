/**
 * @file client_app_engine_internal.hpp
 * @brief Internal shared helpers for `ClientAppEngine` translation units.
 *
 * Architectural role:
 * - Eliminates duplicate protobuf serialization, wall-clock timestamping,
 *   Ed25519 seed-to-keypair derivation, multi-auditor policy extraction, and
 *   secure string zeroization helpers across `client_app_engine.cpp` and
 *   `client_app_engine_extensions.cpp`.
 *
 * Thread safety & zeroization boundary:
 * - All helper functions are stateless and safe to call concurrently.
 * - `derive_ed25519_sk_from_seed()` returns a `SecureByteBuffer` that wipes
 *   itself on scope exit; `wipe_string()` zeroes heap string bytes via
 *   `sodium_memzero()` before clearing.
 */

#pragma once

#include <sodium.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::client::session::detail {

/** @brief Returns current wall-clock UTC timestamp in milliseconds. */
inline int64_t now_utc_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

/** @brief Serializes a protobuf message into a raw byte vector. */
template <typename ProtoMsg>
std::vector<uint8_t> serialize_proto(const ProtoMsg& msg) {
  std::string wire;
  if (!msg.SerializeToString(&wire)) return {};
  return std::vector<uint8_t>(wire.begin(), wire.end());
}

/** @brief Parses a protobuf message from a raw byte vector. */
template <typename ProtoMsg>
bool parse_proto(const std::vector<uint8_t>& bytes, ProtoMsg& out) {
  return out.ParseFromArray(bytes.data(), static_cast<int>(bytes.size()));
}

/**
 * @brief Extracts and validates the active `AuditPolicyConfig` and key version
 *        from a Login, RegisterWithInvite, or GuestLease response protobuf.
 */
template <typename AuthRespProto>
bool parse_audit_policy_from_auth_resp(const AuthRespProto& resp,
                                       shared::crypto::AuditPolicyConfig& out_policy,
                                       uint32_t& out_version) {
  out_version = resp.active_audit_key_version();
  shared::crypto::AuditPolicyConfig policy;
  const auto parsed_mode = shared::crypto::parse_audit_policy_mode(resp.audit_policy_mode());
  policy.mode = parsed_mode.value_or(shared::crypto::AuditPolicyMode::Single);

  // Prefer the v2 multi-auditor roster (`active_audit_auditors`); fall back to the
  // legacy single-auditor `active_tak_x25519_pub` field for backward compatibility.
  if (resp.active_audit_auditors_size() > 0) {
    policy.auditors.reserve(static_cast<size_t>(resp.active_audit_auditors_size()));
    for (const auto& info : resp.active_audit_auditors()) {
      if (info.tak_x25519_pub().size() != 32U) continue;
      shared::crypto::AuditorPublicKey apk;
      apk.auditor_id = info.auditor_id();
      std::memcpy(apk.public_key.data(), info.tak_x25519_pub().data(), 32U);
      policy.auditors.push_back(std::move(apk));
    }
  } else if (resp.active_tak_x25519_pub().size() == 32U) {
    shared::crypto::AuditorPublicKey apk;
    apk.auditor_id = "default";
    std::memcpy(apk.public_key.data(), resp.active_tak_x25519_pub().data(), 32U);
    policy.auditors.push_back(std::move(apk));
  }

  if (!shared::crypto::validate_audit_policy_config(policy)) {
    return false;
  }
  out_policy = std::move(policy);
  return true;
}

/** @brief Derives a 64-byte Ed25519 secret key and 32-byte public key from a 32-byte seed. */
inline shared::crypto::SecureByteBuffer derive_ed25519_sk_from_seed(
    const std::array<uint8_t, 32>& seed,
    std::array<uint8_t, 32>& out_pk) {
  if (sodium_init() < 0) return shared::crypto::SecureByteBuffer{};
  shared::crypto::SecureByteBuffer sk(shared::crypto::Ed25519KeyPair::kSecretKeyBytes);
  if (crypto_sign_ed25519_seed_keypair(out_pk.data(), sk.data(), seed.data()) != 0) {
    return shared::crypto::SecureByteBuffer{};
  }
  return sk;
}

/** @brief Securely zeroes and clears a sensitive `std::string` buffer in RAM. */
inline void wipe_string(std::string& s) {
  if (!s.empty()) {
    sodium_memzero(s.data(), s.size());
    s.clear();
  }
}

}  // namespace teleneko::client::session::detail

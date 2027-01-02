/**
 * @file audit_subkey_deriver.hpp
 * @brief Hardened HKDF-SHA256 derivation of scoped X25519 Tenant Audit Key (TAK) subkeys.
 *
 * Allows an operator to hold a single offline 256-bit `TAK_master_seed` in cold storage
 * and deterministically derive cryptographically isolated X25519 subkey pairs scoped by
 * `(key_version, scope_label)` (e.g., `"2026-Q1"`, `"2026-Q2"`, or a specific `c_<uuidv7>`).
 *
 * Security Invariants:
 * - Hardened one-way derivation (RFC 5869 HKDF-SHA256 with canonical domain separation):
 *   compromising any derived `sub_tak_priv` cannot recover `TAK_master_seed` or any sibling
 *   subkey for another version or scope.
 * - Derived X25519 keypairs are 100% compatible with `DualKeyEnvelope` and
 *   `OfflineAuditDecryptor` without changing wire or database formats.
 */

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"

namespace teleneko::shared::crypto {

/**
 * @brief Deterministic scoped X25519 Tenant Audit Subkey derived from an offline master seed.
 */
struct DerivedAuditSubkey {
  uint32_t key_version = 1;  ///< Monotonic `audit_key_version` bound into the KDF context.
  std::string scope_label;   ///< Human/domain scope label (e.g., `"default"`, `"2026-Q2"`, `"c_<uuidv7>"`).
  X25519KeyPair keypair;     ///< Derived X25519 public/secret keypair (secret wiped on destruction).
};

/**
 * @brief Stateless, thread-safe hardened HKDF-SHA256 deriver for offline Tenant Audit Key (TAK) subkeys.
 *
 * Intermediate HKDF output key material is held in `SecureByteBuffer` and wiped before returning.
 */
class AuditSubkeyDeriver {
 public:
  /// Required size in bytes of the offline root master seed (`TAK_master_seed`).
  static constexpr size_t kMasterSeedBytes = 32;

  /**
   * @brief Generates a fresh 256-bit cryptographically random offline `TAK_master_seed`.
   * @return Self-wiping SecureByteBuffer holding 32 random seed bytes.
   */
  static SecureByteBuffer generate_master_seed();

  /**
   * @brief Deterministically derives a hardened X25519 audit subkey pair from @p master_seed.
   *
   * Uses HKDF-SHA256 with domain-separated salt `"teleneko.v1.tak.master_salt"` and
   * `CanonicalSerializer("teleneko.v1.tak.subkey")` encoding `(key_version, scope_label)`.
   *
   * @param master_seed  32-byte offline root seed (`kMasterSeedBytes`).
   * @param key_version  Audit key version (`>= 1`).
   * @param scope_label  Non-empty scope label (default `"default"`).
   * @return DerivedAuditSubkey on success, or `std::nullopt` on invalid parameters or KDF error.
   */
  static std::optional<DerivedAuditSubkey> derive_subkey(
      std::span<const uint8_t> master_seed,
      uint32_t key_version,
      std::string_view scope_label = "default");
};

}  // namespace teleneko::shared::crypto

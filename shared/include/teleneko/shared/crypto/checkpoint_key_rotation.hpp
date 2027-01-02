/**
 * @file checkpoint_key_rotation.hpp
 * @brief Signed rotation certificate chain for `checkpoint_ed25519.key` (`KEY-4`).
 *
 * Allows a server to smoothly rotate its Merkle checkpoint Ed25519 signing key by signing a
 * `CheckpointKeyRotationCert` with the old pinned key over `(key_version, old_pub, new_pub, valid_from_ms)`.
 * Clients accept the new pinned key if and only if the old pinned key's signature verifies.
 *
 * @note Security invariant: Signatures bind all fields through CanonicalSerializer under a
 *       dedicated domain-separation tag and reject self-delegation (`old_pub == new_pub`) or
 *       `key_version < 2`.
 * @note Thread-safety: Stateless pure functions; safe to call concurrently across threads.
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>

#include "teleneko/shared/crypto/ed25519_signature.hpp"

namespace teleneko::shared::crypto {

/**
 * @brief Signed delegation certificate transitioning a server's checkpoint Ed25519 key.
 */
struct CheckpointKeyRotationCert {
  uint32_t key_version = 2;                       ///< Monotonic checkpoint key version (`>= 2`).
  std::array<uint8_t, 32> old_ed25519_pub{};      ///< Previous pinned Ed25519 public key.
  std::array<uint8_t, 32> new_ed25519_pub{};      ///< Replacement Ed25519 public key.
  int64_t valid_from_ms = 0;                      ///< Activation timestamp (UTC epoch ms).
  std::array<uint8_t, 64> signed_by_old_key{};    ///< Ed25519 signature produced by `old_ed25519_pub`'s private key.
};

/**
 * @brief Signs a `CheckpointKeyRotationCert` using @p old_keypair delegating to @p new_ed25519_pub.
 * @param old_keypair     Currently active checkpoint Ed25519 key pair performing the delegation.
 * @param new_ed25519_pub 32-byte replacement Ed25519 public key (must differ from `old_keypair.public_key`).
 * @param key_version     Target monotonic key version (`>= 2`).
 * @param valid_from_ms   UTC epoch millisecond timestamp from which the new key becomes valid.
 * @return Signed CheckpointKeyRotationCert on success, or `std::nullopt` on invalid arguments or signing failure.
 */
std::optional<CheckpointKeyRotationCert> sign_checkpoint_key_rotation(
    const Ed25519KeyPair& old_keypair,
    const std::array<uint8_t, 32>& new_ed25519_pub,
    uint32_t key_version,
    int64_t valid_from_ms);

/**
 * @brief Verifies @p cert against the client's currently pinned @p expected_old_pub.
 * @param cert             Candidate rotation certificate received from the server.
 * @param expected_old_pub 32-byte Ed25519 public key currently pinned by the verifier.
 * @return `true` if `cert.key_version >= 2`, `cert.old_ed25519_pub == expected_old_pub`,
 *         keys differ, and `cert.signed_by_old_key` verifies under `expected_old_pub`.
 */
bool verify_checkpoint_key_rotation(const CheckpointKeyRotationCert& cert,
                                    const std::array<uint8_t, 32>& expected_old_pub) noexcept;

}  // namespace teleneko::shared::crypto

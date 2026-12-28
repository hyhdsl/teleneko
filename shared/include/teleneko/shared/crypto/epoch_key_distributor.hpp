/**
 * @file epoch_key_distributor.hpp
 * @brief Per-device Track A epoch key sealing and compact binary bundle serialization.
 *
 * When a Track A chat rotates its epoch key (for example after kicking a member or revoking
 * a device), the new 256-bit epoch key is sealed individually for each remaining active device
 * using ephemeral X25519 + HKDF-SHA256 + XChaCha20-Poly1305. Removed members cannot decrypt
 * future epoch keys even if they observe the database or wire bundle.
 */

#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::shared::crypto {

/**
 * @brief Single per-device wrapped Track A epoch key entry inside a rotation bundle.
 */
struct DeviceWrappedEpochKey {
  std::string device_id;            ///< Target device identifier (`d_<uuidv7>`).
  /// Fixed 104-byte sealed blob: `eph_x25519_pub(32) || nonce(24) || xchacha20poly1305_ct(48)`.
  std::vector<uint8_t> sealed_blob;
};

/**
 * @brief Stateless helper for per-device Track A epoch key sealing, unsealing, and bundle encoding.
 *
 * Cryptographic construction per device:
 * 1. Generate an ephemeral X25519 key pair `(eph_sk, eph_pk)`.
 * 2. Compute `shared = X25519(eph_sk, device_x25519_pub)`.
 * 3. Construct canonical AAD `"teleneko.v1.epoch_wrap.aad" || chat_id || epoch || device_id`.
 * 4. Derive `wrap_key = HKDF-SHA256(ikm = shared, salt = "teleneko.v1.epoch_wrap", info = aad, len = 32)`.
 * 5. Encrypt `epoch_key(32)` under `(wrap_key, random_nonce(24), aad)` with XChaCha20-Poly1305.
 * 6. Output `eph_pk(32) || nonce(24) || ciphertext(32) || tag(16)` (104 bytes).
 */
class EpochKeyDistributor {
 public:
  static constexpr size_t kEpochKeyBytes = 32;                   ///< 256-bit chat epoch key size.
  static constexpr size_t kSealedBlobBytes = 32 + 24 + 32 + 16;  ///< Fixed 104-byte sealed blob size.

  /**
   * @brief Seals a 32-byte Track A epoch key specifically for one recipient device.
   * @param chat_id Track A chat identifier (`c_<uuidv7>`) bound into AAD and HKDF info.
   * @param epoch Target epoch number bound into AAD and HKDF info.
   * @param device_id Recipient device identifier (`d_<uuidv7>`) bound into AAD and HKDF info.
   * @param epoch_key 32-byte plaintext epoch key to wrap (`kEpochKeyBytes`).
   * @param device_x25519_pub Recipient device's 32-byte static X25519 public key.
   * @return 104-byte sealed blob on success, or `std::nullopt` on invalid key sizes or crypto failure.
   */
  static std::optional<std::vector<uint8_t>> seal_for_device(
      std::string_view chat_id,
      uint64_t epoch,
      std::string_view device_id,
      std::span<const uint8_t> epoch_key,
      std::span<const uint8_t> device_x25519_pub);

  /**
   * @brief Unseals a 104-byte per-device epoch key blob using the recipient device's secret key.
   * @param chat_id Expected Track A chat identifier (`c_<uuidv7>`).
   * @param epoch Expected epoch number.
   * @param device_id Expected recipient device identifier (`d_<uuidv7>`).
   * @param sealed_blob 104-byte blob produced by seal_for_device() (`kSealedBlobBytes`).
   * @param device_x25519_secret Recipient device's 32-byte X25519 secret key.
   * @return 32-byte epoch key in a SecureByteBuffer, or `std::nullopt` on authentication failure.
   */
  static std::optional<SecureByteBuffer> open_for_device(
      std::string_view chat_id,
      uint64_t epoch,
      std::string_view device_id,
      std::span<const uint8_t> sealed_blob,
      const SecureByteBuffer& device_x25519_secret);

  /**
   * @brief Serializes a list of DeviceWrappedEpochKey entries into a compact big-endian binary bundle.
   *
   * Wire layout: `uint32_be(count)` followed by `count` records of
   * `uint16_be(id_len) || device_id || uint16_be(blob_len) || sealed_blob`.
   *
   * @param entries Per-device wrapped epoch key entries.
   * @return Encoded binary bundle suitable for database storage or wire transmission.
   */
  static std::vector<uint8_t> encode_device_key_bundle(
      const std::vector<DeviceWrappedEpochKey>& entries);

  /**
   * @brief Decodes a binary bundle produced by encode_device_key_bundle().
   *
   * Enforces an upper bound of 1024 entries per bundle and rejects truncated or trailing bytes.
   * An empty input span decodes to an empty vector.
   *
   * @param encoded Raw binary bundle bytes.
   * @return Decoded vector of DeviceWrappedEpochKey entries, or `std::nullopt` if malformed.
   */
  static std::optional<std::vector<DeviceWrappedEpochKey>> decode_device_key_bundle(
      std::span<const uint8_t> encoded);
};

}  // namespace teleneko::shared::crypto

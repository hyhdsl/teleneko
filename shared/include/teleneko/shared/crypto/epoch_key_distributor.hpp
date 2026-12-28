#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::shared::crypto {

struct DeviceWrappedEpochKey {
  std::string device_id;            // d_<uuidv7>
  std::vector<uint8_t> sealed_blob; // eph_x25519_pub(32) || nonce(24) || xchacha20poly1305_ct(48)
};

// Per-device Track A epoch key redistribution via ephemeral X25519 + HKDF-SHA256 + XChaCha20-Poly1305.
// Ensures kicked/left members cannot decrypt future epoch keys even if they observe DB/network blobs.
class EpochKeyDistributor {
 public:
  static constexpr size_t kEpochKeyBytes = 32;
  static constexpr size_t kSealedBlobBytes = 32 + 24 + 32 + 16;  // 104 bytes

  static std::optional<std::vector<uint8_t>> seal_for_device(
      std::string_view chat_id,
      uint64_t epoch,
      std::string_view device_id,
      std::span<const uint8_t> epoch_key,
      std::span<const uint8_t> device_x25519_pub);

  static std::optional<SecureByteBuffer> open_for_device(
      std::string_view chat_id,
      uint64_t epoch,
      std::string_view device_id,
      std::span<const uint8_t> sealed_blob,
      const SecureByteBuffer& device_x25519_secret);

  static std::vector<uint8_t> encode_device_key_bundle(
      const std::vector<DeviceWrappedEpochKey>& entries);

  static std::optional<std::vector<DeviceWrappedEpochKey>> decode_device_key_bundle(
      std::span<const uint8_t> encoded);
};

}  // namespace teleneko::shared::crypto

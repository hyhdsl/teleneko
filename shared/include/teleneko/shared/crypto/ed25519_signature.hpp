#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>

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

}  // namespace teleneko::shared::crypto

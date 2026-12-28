#include "teleneko/shared/crypto/ed25519_signature.hpp"

#include <sodium.h>

#include <stdexcept>

namespace teleneko::shared::crypto {

namespace {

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

}  // namespace teleneko::shared::crypto

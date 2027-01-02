/**
 * @file aead_cipher.cpp
 * @brief Implementation of XChaCha20-Poly1305 (libsodium) and AES-256-GCM (OpenSSL EVP) ciphers.
 *
 * Security & memory-safety invariants:
 * - XChaCha20-Poly1305 uses 192-bit random nonces (`randombytes_buf`) and libsodium's
 *   one-shot detached-tag-appended IETF construction (`ciphertext || tag(16)`).
 * - AES-256-GCM uses an isolated RAII `EVP_CIPHER_CTX` per call and checks OpenSSL `int`
 *   length ceilings before passing spans to EVP APIs.
 * - On any decryption or tag-verification failure, candidate plaintext buffers are wiped
 *   immediately via `SecureByteBuffer::wipe()` before returning `std::nullopt`.
 */

#include "teleneko/shared/crypto/aead_cipher.hpp"

#include <openssl/evp.h>
#include <sodium.h>

#include <limits>
#include <memory>
#include <stdexcept>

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

/// @brief RAII deleter for OpenSSL `EVP_CIPHER_CTX` handles.
struct EvpCipherCtxDeleter {
  void operator()(EVP_CIPHER_CTX* ctx) const noexcept { EVP_CIPHER_CTX_free(ctx); }
};
using UniqueCipherCtx = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;

}  // namespace

std::array<uint8_t, XChaCha20Poly1305Cipher::kNonceBytes>
XChaCha20Poly1305Cipher::generate_nonce() {
  ensure_sodium();
  std::array<uint8_t, kNonceBytes> nonce{};
  randombytes_buf(nonce.data(), nonce.size());
  return nonce;
}

std::optional<std::vector<uint8_t>> XChaCha20Poly1305Cipher::encrypt(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> aad) {
  ensure_sodium();
  if (key.size() != kKeyBytes || nonce.size() != kNonceBytes) {
    return std::nullopt;
  }

  // Allocate exact output size: plaintext bytes + 16-byte Poly1305 authentication tag.
  std::vector<uint8_t> out(plaintext.size() + kTagBytes);
  unsigned long long out_len = 0;
  // Pass nullptr (not dangling .data()) for empty spans to satisfy sanitizer/UBSan rules.
  const int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
      out.data(),
      &out_len,
      plaintext.empty() ? nullptr : plaintext.data(),
      plaintext.size(),
      aad.empty() ? nullptr : aad.data(),
      aad.size(),
      nullptr,
      nonce.data(),
      key.data());
  if (rc != 0) {
    return std::nullopt;
  }
  out.resize(static_cast<size_t>(out_len));
  return out;
}

std::optional<SecureByteBuffer> XChaCha20Poly1305Cipher::decrypt(
    std::span<const uint8_t> key,
    std::span<const uint8_t> nonce,
    std::span<const uint8_t> ciphertext_with_tag,
    std::span<const uint8_t> aad) {
  ensure_sodium();
  if (key.size() != kKeyBytes || nonce.size() != kNonceBytes ||
      ciphertext_with_tag.size() < kTagBytes) {
    return std::nullopt;
  }

  SecureByteBuffer plaintext(ciphertext_with_tag.size() - kTagBytes);
  unsigned long long pt_len = 0;
  const int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
      plaintext.empty() ? nullptr : plaintext.data(),
      &pt_len,
      nullptr,
      ciphertext_with_tag.data(),
      ciphertext_with_tag.size(),
      aad.empty() ? nullptr : aad.data(),
      aad.size(),
      nonce.data(),
      key.data());
  if (rc != 0) {
    // Authentication failed: wipe any partial output before releasing the buffer.
    plaintext.wipe();
    return std::nullopt;
  }
  if (pt_len != plaintext.size()) {
    // Defense-in-depth length check against unexpected libsodium truncation.
    plaintext.wipe();
    return std::nullopt;
  }
  return plaintext;
}

std::array<uint8_t, Aes256GcmCipher::kIvBytes> Aes256GcmCipher::generate_iv() {
  ensure_sodium();
  std::array<uint8_t, kIvBytes> iv{};
  randombytes_buf(iv.data(), iv.size());
  return iv;
}

std::optional<std::vector<uint8_t>> Aes256GcmCipher::encrypt(
    std::span<const uint8_t> key,
    std::span<const uint8_t> iv,
    std::span<const uint8_t> plaintext,
    std::span<const uint8_t> aad) {
  // OpenSSL EVP APIs accept `int` lengths; reject inputs that would overflow signed 32-bit int.
  if (key.size() != kKeyBytes || iv.size() != kIvBytes ||
      plaintext.size() > static_cast<size_t>(std::numeric_limits<int>::max()) ||
      aad.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
    return std::nullopt;
  }

  UniqueCipherCtx ctx(EVP_CIPHER_CTX_new());
  if (!ctx) {
    return std::nullopt;
  }

  if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
    return std::nullopt;
  }
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kIvBytes), nullptr) !=
      1) {
    return std::nullopt;
  }
  if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), iv.data()) != 1) {
    return std::nullopt;
  }

  // Feed AAD with a null output pointer so OpenSSL updates the GMAC accumulator only.
  int len = 0;
  if (!aad.empty()) {
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) !=
        1) {
      return std::nullopt;
    }
  }

  // Output layout: ciphertext(plaintext.size()) || gmac_tag(16).
  std::vector<uint8_t> out(plaintext.size() + kTagBytes);
  int ct_len = 0;
  if (!plaintext.empty()) {
    if (EVP_EncryptUpdate(
            ctx.get(), out.data(), &len, plaintext.data(), static_cast<int>(plaintext.size())) !=
        1) {
      return std::nullopt;
    }
    ct_len = len;
  }

  int final_len = 0;
  if (EVP_EncryptFinal_ex(ctx.get(), out.data() + ct_len, &final_len) != 1) {
    return std::nullopt;
  }
  ct_len += final_len;

  if (EVP_CIPHER_CTX_ctrl(
          ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(kTagBytes), out.data() + ct_len) != 1) {
    return std::nullopt;
  }

  out.resize(static_cast<size_t>(ct_len) + kTagBytes);
  return out;
}

std::optional<SecureByteBuffer> Aes256GcmCipher::decrypt(
    std::span<const uint8_t> key,
    std::span<const uint8_t> iv,
    std::span<const uint8_t> ciphertext_with_tag,
    std::span<const uint8_t> aad) {
  if (key.size() != kKeyBytes || iv.size() != kIvBytes ||
      ciphertext_with_tag.size() < kTagBytes ||
      ciphertext_with_tag.size() > static_cast<size_t>(std::numeric_limits<int>::max()) ||
      aad.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
    return std::nullopt;
  }

  const size_t ct_size = ciphertext_with_tag.size() - kTagBytes;
  const uint8_t* tag_ptr = ciphertext_with_tag.data() + ct_size;

  UniqueCipherCtx ctx(EVP_CIPHER_CTX_new());
  if (!ctx) {
    return std::nullopt;
  }

  if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
    return std::nullopt;
  }
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(kIvBytes), nullptr) !=
      1) {
    return std::nullopt;
  }
  if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), iv.data()) != 1) {
    return std::nullopt;
  }

  int len = 0;
  if (!aad.empty()) {
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(), static_cast<int>(aad.size())) !=
        1) {
      return std::nullopt;
    }
  }

  SecureByteBuffer plaintext(ct_size);
  int pt_len = 0;
  if (ct_size > 0) {
    if (EVP_DecryptUpdate(ctx.get(),
                          plaintext.data(),
                          &len,
                          ciphertext_with_tag.data(),
                          static_cast<int>(ct_size)) != 1) {
      plaintext.wipe();
      return std::nullopt;
    }
    pt_len = len;
  }

  // Supply the expected 16-byte GCM tag before calling EVP_DecryptFinal_ex so OpenSSL
  // performs constant-time tag verification at finalization.
  if (EVP_CIPHER_CTX_ctrl(ctx.get(),
                          EVP_CTRL_GCM_SET_TAG,
                          static_cast<int>(kTagBytes),
                          const_cast<uint8_t*>(tag_ptr)) != 1) {
    plaintext.wipe();
    return std::nullopt;
  }

  int final_len = 0;
  if (EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + pt_len, &final_len) != 1) {
    // Authentication failed: wipe any unauthenticated plaintext bytes before returning.
    plaintext.wipe();
    return std::nullopt;
  }

  if (pt_len < 0 || final_len < 0 ||
      static_cast<size_t>(pt_len) + static_cast<size_t>(final_len) != ct_size) {
    plaintext.wipe();
    return std::nullopt;
  }
  return plaintext;
}

}  // namespace teleneko::shared::crypto

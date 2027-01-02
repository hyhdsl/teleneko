/**
 * @file secure_byte_buffer.cpp
 * @brief Implementation of SecureByteBuffer and compiler-resistant memory zeroization.
 *
 * Secret-memory zeroization boundary:
 * - Every destruction, explicit `wipe()`, or move-assignment overwrite invokes
 *   `wipe_memory()`, which applies BOTH `sodium_memzero()` and `OPENSSL_cleanse()`
 *   to defeat dead-store elimination across GCC/Clang/MSVC optimizers.
 * - Equality checks use `sodium_memcmp()` for constant-time comparison (after
 *   length matching) to avoid timing side channels on MACs, keys, or OTPs.
 */

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

#include <openssl/crypto.h>
#include <sodium.h>

#include <stdexcept>
#include <utility>

namespace teleneko::shared::crypto {

namespace {

/**
 * @brief Thread-safe one-time initialization of libsodium.
 */
void ensure_sodium_ready() {
  static const bool kInit = []() {
    if (sodium_init() < 0) {
      throw std::runtime_error("libsodium initialization failed");
    }
    return true;
  }();
  (void)kInit;
}

}  // namespace

void wipe_memory(void* ptr, size_t len) noexcept {
  if (ptr == nullptr || len == 0) {
    return;
  }
  // Dual-backend zeroization prevents dead-store elimination across compilers/platforms.
  sodium_memzero(ptr, len);
  OPENSSL_cleanse(ptr, len);
}

SecureByteBuffer::SecureByteBuffer(size_t size) : data_(size, 0) {}

SecureByteBuffer::SecureByteBuffer(std::span<const uint8_t> source)
    : data_(source.begin(), source.end()) {}

SecureByteBuffer::~SecureByteBuffer() { wipe(); }

SecureByteBuffer::SecureByteBuffer(SecureByteBuffer&& other) noexcept
    : data_(std::move(other.data_)) {}

SecureByteBuffer& SecureByteBuffer::operator=(SecureByteBuffer&& other) noexcept {
  if (this != &other) {
    // Scrub previously owned secret bytes before releasing/replacing the underlying storage.
    wipe();
    data_ = std::move(other.data_);
  }
  return *this;
}

SecureByteBuffer SecureByteBuffer::random(size_t size) {
  ensure_sodium_ready();
  SecureByteBuffer buf(size);
  if (size > 0) {
    randombytes_buf(buf.data(), buf.size());
  }
  return buf;
}

void SecureByteBuffer::wipe() noexcept {
  if (!data_.empty()) {
    wipe_memory(data_.data(), data_.size());
    data_.clear();
  }
}

bool SecureByteBuffer::constant_time_equals(std::span<const uint8_t> other) const noexcept {
  if (data_.size() != other.size()) {
    return false;
  }
  if (data_.empty()) {
    return true;
  }
  // Constant-time bytewise comparison avoids early-exit timing leaks.
  return sodium_memcmp(data_.data(), other.data(), data_.size()) == 0;
}

}  // namespace teleneko::shared::crypto

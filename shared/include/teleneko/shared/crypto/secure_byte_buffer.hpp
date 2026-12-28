#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace teleneko::shared::crypto {

// RAII secret-bearing byte container.
// Zeroization boundary: unconditionally wipes underlying memory via sodium_memzero
// and OPENSSL_cleanse on destruction, clear(), resize-shrink, or move-assignment.
// Non-copyable to prevent accidental untracked secret duplication on the heap.
class SecureByteBuffer {
 public:
  SecureByteBuffer() = default;
  explicit SecureByteBuffer(size_t size);
  explicit SecureByteBuffer(std::span<const uint8_t> source);

  ~SecureByteBuffer();

  SecureByteBuffer(const SecureByteBuffer&) = delete;
  SecureByteBuffer& operator=(const SecureByteBuffer&) = delete;

  SecureByteBuffer(SecureByteBuffer&& other) noexcept;
  SecureByteBuffer& operator=(SecureByteBuffer&& other) noexcept;

  // Fills a new SecureByteBuffer with cryptographically secure random bytes (libsodium).
  static SecureByteBuffer random(size_t size);

  // Explicitly zeroes all allocated memory and resets size to 0.
  void wipe() noexcept;

  // Constant-time equality comparison (libsodium sodium_memcmp).
  bool constant_time_equals(std::span<const uint8_t> other) const noexcept;

  uint8_t* data() noexcept { return data_.data(); }
  const uint8_t* data() const noexcept { return data_.data(); }
  size_t size() const noexcept { return data_.size(); }
  bool empty() const noexcept { return data_.empty(); }

  std::span<uint8_t> mutable_span() noexcept { return data_; }
  std::span<const uint8_t> span() const noexcept { return data_; }

 private:
  std::vector<uint8_t> data_;
};

// Utility helper to wipe arbitrary raw sensitive memory regions.
void wipe_memory(void* ptr, size_t len) noexcept;

}  // namespace teleneko::shared::crypto

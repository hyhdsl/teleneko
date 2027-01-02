/**
 * @file secure_byte_buffer.hpp
 * @brief RAII self-zeroizing byte container and memory-wiping helper for cryptographic secrets.
 *
 * Designed as the standard zeroization boundary across Teleneko for secret keys, shared DH
 * secrets, DEKs, TOTP secrets, and decrypted plaintexts. Non-copyable by design to prevent
 * accidental untracked duplication of secret material on the heap.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace teleneko::shared::crypto {

/**
 * @brief Non-copyable RAII secret-bearing byte buffer with guaranteed zeroization on destruction.
 *
 * Security invariant: Underlying memory is unconditionally wiped using both libsodium's
 * `sodium_memzero` and OpenSSL's `OPENSSL_cleanse` on destruction, explicit wipe(), or
 * move-assignment overwrite so compilers cannot dead-store-eliminate the cleanup.
 *
 * @note Thread-safety: Like `std::vector`, concurrent reads are safe; concurrent mutation
 *       requires external synchronization.
 */
class SecureByteBuffer {
 public:
  /// @brief Constructs an empty zero-length SecureByteBuffer.
  SecureByteBuffer() = default;

  /**
   * @brief Constructs a zero-initialized SecureByteBuffer of @p size bytes.
   * @param size Number of bytes to allocate.
   */
  explicit SecureByteBuffer(size_t size);

  /**
   * @brief Copies @p source bytes into a newly owned SecureByteBuffer.
   * @param source Source byte slice to copy into self-wiping storage.
   */
  explicit SecureByteBuffer(std::span<const uint8_t> source);

  /// @brief Destructor; unconditionally wipes underlying memory via wipe().
  ~SecureByteBuffer();

  /// Copy construction is deleted to prevent untracked heap copies of secret material.
  SecureByteBuffer(const SecureByteBuffer&) = delete;
  /// Copy assignment is deleted to prevent untracked heap copies of secret material.
  SecureByteBuffer& operator=(const SecureByteBuffer&) = delete;

  /**
   * @brief Transfers ownership of the secret buffer without copying secret bytes.
   * @param other Source buffer left empty after move.
   */
  SecureByteBuffer(SecureByteBuffer&& other) noexcept;

  /**
   * @brief Wipes existing contents before taking ownership of @p other's buffer.
   * @param other Source buffer left empty after move.
   * @return Reference to `*this`.
   */
  SecureByteBuffer& operator=(SecureByteBuffer&& other) noexcept;

  /**
   * @brief Allocates a SecureByteBuffer of @p size bytes filled with CSPRNG randomness.
   * @param size Number of random bytes to generate via libsodium's `randombytes_buf`.
   * @return Newly populated SecureByteBuffer.
   * @throws std::runtime_error If libsodium fails to initialize.
   */
  static SecureByteBuffer random(size_t size);

  /**
   * @brief Explicitly zeroizes all owned bytes via wipe_memory() and resets size to 0.
   */
  void wipe() noexcept;

  /**
   * @brief Constant-time equality comparison using libsodium's `sodium_memcmp`.
   * @param other Byte span to compare against.
   * @return `true` if sizes match and all bytes are equal; `false` otherwise.
   */
  bool constant_time_equals(std::span<const uint8_t> other) const noexcept;

  /// @brief Returns a mutable pointer to the underlying secret bytes.
  uint8_t* data() noexcept { return data_.data(); }
  /// @brief Returns a read-only pointer to the underlying secret bytes.
  const uint8_t* data() const noexcept { return data_.data(); }
  /// @brief Returns the number of bytes currently held.
  size_t size() const noexcept { return data_.size(); }
  /// @brief Returns `true` if the buffer holds zero bytes.
  bool empty() const noexcept { return data_.empty(); }

  /// @brief Returns a mutable `std::span<uint8_t>` view over the buffer.
  std::span<uint8_t> mutable_span() noexcept { return data_; }
  /// @brief Returns a read-only `std::span<const uint8_t>` view over the buffer.
  std::span<const uint8_t> span() const noexcept { return data_; }

 private:
  std::vector<uint8_t> data_;  ///< Owned secret bytes unconditionally wiped in wipe() / destructor.
};

/**
 * @brief Zeroizes an arbitrary sensitive memory region in a compiler-resistant manner.
 *
 * Invokes both `sodium_memzero` and `OPENSSL_cleanse` for defense-in-depth across toolchains.
 * Safe to call with `ptr == nullptr` or `len == 0` (no-op).
 *
 * @param ptr Pointer to the sensitive memory buffer.
 * @param len Number of bytes to overwrite with zeroes.
 */
void wipe_memory(void* ptr, size_t len) noexcept;

}  // namespace teleneko::shared::crypto

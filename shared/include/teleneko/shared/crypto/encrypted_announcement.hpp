/**
 * @file encrypted_announcement.hpp
 * @brief End-to-end encrypted and signed Track A group announcement codec (`ST-6`).
 *
 * Announcements are encrypted with the chat's active Epoch key (`XChaCha20-Poly1305`)
 * with AAD binding `(chat_id, announcement_id, epoch, sender_id, sender_device_id, created_at_ms)`
 * and authenticated by the sender's device Ed25519 signature over the canonical blob.
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/protocol/message_content_codec.hpp"

namespace teleneko::shared::crypto {

/**
 * @brief Sealed Track A group announcement ready for storage in `chats.announcement_blob` / `announcement_sig`.
 */
struct SealedAnnouncement {
  std::vector<uint8_t> blob;       ///< `"TKA1"` header + 24B nonce + XChaCha20-Poly1305 ciphertext.
  std::array<uint8_t, 64> sig{};   ///< Sender device Ed25519 signature over `(chat_id, announcement_id, blob)`.
};

/**
 * @brief Decrypted and Ed25519-verified Track A group announcement.
 */
struct OpenedAnnouncement {
  uint64_t epoch = 0;
  int64_t created_at_ms = 0;
  std::string sender_id;
  std::string sender_device_id;
  std::string body;
  std::optional<protocol::GpgSignature> gpg_signature;
};

/**
 * @brief Stateless E2EE announcement sealer and verifier.
 */
class EncryptedAnnouncementCodec {
 public:
  /**
   * @brief Encrypts @p body under @p epoch_key and signs the resulting blob with @p sender_ed25519_sk.
   */
  static std::optional<SealedAnnouncement> seal(
      std::string_view chat_id,
      std::string_view announcement_id,
      uint64_t epoch,
      std::string_view sender_id,
      std::string_view sender_device_id,
      int64_t created_at_ms,
      std::string_view body,
      std::span<const uint8_t> epoch_key,
      const SecureByteBuffer& sender_ed25519_sk,
      std::optional<protocol::GpgSignature> gpg_signature = std::nullopt);

  /**
   * @brief Extracts unencrypted routing metadata (`epoch`, `sender_id`, `sender_device_id`, `created_at_ms`)
   *        from a `"TKA1"` announcement blob so receivers can look up the matching epoch key and sender pubkey.
   */
  static std::optional<OpenedAnnouncement> peek_metadata(std::span<const uint8_t> blob);

  /**
   * @brief Verifies the sender's Ed25519 signature and decrypts @p blob under @p epoch_key.
   *
   * Returns `std::nullopt` if the signature, AAD, Poly1305 tag, or payload encoding is invalid.
   */
  static std::optional<OpenedAnnouncement> open_and_verify(
      std::string_view chat_id,
      std::string_view announcement_id,
      std::span<const uint8_t> blob,
      std::span<const uint8_t> sig,
      std::span<const uint8_t> epoch_key,
      std::span<const uint8_t> sender_device_ed25519_pub);

  /// @brief Returns `true` if @p blob starts with the `"TKA1"` encrypted announcement magic header.
  static bool is_encrypted_announcement_blob(std::span<const uint8_t> blob) noexcept;
};

}  // namespace teleneko::shared::crypto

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
  uint64_t epoch = 0;                                   ///< Chat epoch key version used to seal the announcement.
  int64_t created_at_ms = 0;                            ///< Publisher-declared UTC epoch timestamp in milliseconds.
  std::string sender_id;                                ///< Publisher principal identifier (`u_<uuidv7>`).
  std::string sender_device_id;                         ///< Publisher device identifier (`d_<uuidv7>`).
  std::string body;                                     ///< Decrypted UTF-8 announcement body text.
  std::optional<protocol::GpgSignature> gpg_signature;  ///< Optional detached personal OpenPGP authorship signature.
};

/**
 * @brief Stateless, thread-safe E2EE announcement sealer and verifier.
 */
class EncryptedAnnouncementCodec {
 public:
  /**
   * @brief Encrypts @p body under @p epoch_key and signs the resulting blob with @p sender_ed25519_sk.
   * @param chat_id           Track A chat identifier (`c_<uuidv7>`).
   * @param announcement_id   Unique announcement revision identifier.
   * @param epoch             Active chat epoch key version.
   * @param sender_id         Publisher user identifier (`u_<uuidv7>`).
   * @param sender_device_id  Publisher device identifier (`d_<uuidv7>`).
   * @param created_at_ms     UTC epoch millisecond timestamp bound into AAD and blob header.
   * @param body              UTF-8 announcement text to encrypt.
   * @param epoch_key         32-byte chat epoch symmetric key.
   * @param sender_ed25519_sk Publisher device's 64-byte Ed25519 signing secret key.
   * @param gpg_signature     Optional detached OpenPGP authorship signature carried inside E2EE plaintext.
   * @return SealedAnnouncement containing wire blob and 64-byte signature, or `std::nullopt` on error.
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
   * @param blob Raw `"TKA1"` announcement bytes (untrusted input; bounds-checked before reading).
   * @return Partially populated OpenedAnnouncement (with empty `body`), or `std::nullopt` if malformed.
   */
  static std::optional<OpenedAnnouncement> peek_metadata(std::span<const uint8_t> blob);

  /**
   * @brief Verifies the sender's Ed25519 signature and decrypts @p blob under @p epoch_key.
   *
   * Returns `std::nullopt` if the signature, AAD, Poly1305 tag, or payload encoding is invalid.
   *
   * @param chat_id                   Track A chat identifier (`c_<uuidv7>`).
   * @param announcement_id           Announcement revision identifier bound into signature and AAD.
   * @param blob                      Raw `"TKA1"` encrypted announcement blob.
   * @param sig                       64-byte Ed25519 signature produced by `seal()`.
   * @param epoch_key                 32-byte chat epoch key matching the blob's `epoch`.
   * @param sender_device_ed25519_pub 32-byte Ed25519 public key of `sender_device_id`.
   * @return Verified OpenedAnnouncement on success, or `std::nullopt` on authentication/parse failure.
   */
  static std::optional<OpenedAnnouncement> open_and_verify(
      std::string_view chat_id,
      std::string_view announcement_id,
      std::span<const uint8_t> blob,
      std::span<const uint8_t> sig,
      std::span<const uint8_t> epoch_key,
      std::span<const uint8_t> sender_device_ed25519_pub);

  /**
   * @brief Checks whether @p blob starts with the `"TKA1"` encrypted announcement magic header.
   * @param blob Candidate announcement payload bytes.
   * @return `true` if `blob.size() >= 4` and begins with `"TKA1"`, `false` otherwise.
   */
  static bool is_encrypted_announcement_blob(std::span<const uint8_t> blob) noexcept;
};

}  // namespace teleneko::shared::crypto

/**
 * @file message_content_codec.hpp
 * @brief Unified versioned E2EE message plaintext content model and codec.
 *
 * Defines the canonical structured payload carried inside encrypted message
 * ciphertexts for both Track A (`DualKeyEnvelope.ciphertext`) and Track B
 * (`RatchetMessageFrame.ciphertext`). Standardizing this layer ensures all
 * frontends (TUI, GUI, bots) interoperate cleanly on text, Markdown, replies,
 * mentions, and E2EE attachment decryption keys.
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace teleneko::shared::protocol {

/**
 * @brief Semantic kind of a decrypted message content payload.
 */
enum class MessageContentKind : uint8_t {
  Unspecified = 0,   ///< Invalid / uninitialized kind (rejected by validator).
  Text = 1,          ///< Plain UTF-8 text message.
  Markdown = 2,      ///< Markdown-formatted UTF-8 message.
  Media = 3,         ///< Media-first message with optional caption in `body`.
  SystemNotice = 4,  ///< Client-rendered structured system notice.
};

/**
 * @brief End-to-end encrypted media attachment descriptor carried inside message plaintext.
 */
struct MediaAttachment {
  std::string sha256_hex;              ///< 64 lowercase hex characters identifying the CAS blob.
  std::array<uint8_t, 32> file_key{};  ///< 32-byte XChaCha20-Poly1305 file decryption key.
  std::array<uint8_t, 24> file_nonce{};///< 24-byte XChaCha20-Poly1305 file nonce.
  std::string filename;                ///< Sanitized display filename (<= 255 bytes, no path separators).
  std::string mime_type;               ///< MIME type string (<= 128 bytes).
  uint64_t size_bytes = 0;             ///< Plaintext file size in bytes.
  uint32_t width = 0;                  ///< Optional media pixel width.
  uint32_t height = 0;                 ///< Optional media pixel height.
};

/**
 * @brief Principal mention reference embedded in a structured message.
 */
struct MessageMentionInfo {
  std::string principal_id;   ///< Canonical `u_<uuidv7>` or `g_<uuidv7>` identifier.
  std::string display_label;  ///< Optional display label (<= 128 bytes).
};

/**
 * @brief Lightweight E2EE preview of a quoted/replied-to message.
 */
struct ReplyQuoteInfo {
  std::string target_message_id;  ///< Canonical `m_<uuidv7>` of the quoted message.
  std::string target_sender_id;   ///< Canonical `u_<uuidv7>` or `g_<uuidv7>` author of the quoted message.
  std::string snippet;            ///< Truncated UTF-8 preview snippet (<= 256 bytes).
};

/**
 * @brief Optional E2EE forward attribution carried when a message is forwarded.
 *
 * Track A messages are strictly immutable after sending (recall + resend only; no in-place
 * edit). Forwarding re-encrypts a cloned payload for the target Track A chat with this
 * provenance tag while stripping original reply pointers and group mentions.
 */
struct ForwardOrigin {
  bool is_forwarded = false;       ///< True when this message was forwarded from another message.
  std::string origin_sender_hint;  ///< Optional display label of the original author (<= 128 bytes).
  int64_t origin_created_at_ms = 0;///< Optional UTC timestamp of the original message.
};

/**
 * @brief Optional detached OpenPGP/GPG signature proving personal authorship of a message or announcement.
 *
 * Unlike `sig_sender` (automatic per-device Ed25519 signature), `GpgSignature` is explicitly
 * produced by the author's external OpenPGP key (e.g. hardware token / YubiKey / local GPG)
 * over `MessageContentCodec::canonical_gpg_signable_text()` and verified offline against the
 * sender's hosted GPG public key.
 */
struct GpgSignature {
  std::string key_fingerprint;    ///< 40-hex (OpenPGP v4) or 64-hex (v5/v6) uppercase fingerprint.
  std::string armored_signature;  ///< Detached ASCII-armored PGP signature block (<= 16 KiB).
};

/**
 * @brief Context binding metadata for `teleneko.v2.gpg.content` anti-replay GPG signatures.
 */
struct GpgSignContext {
  std::string chat_id;                   ///< Canonical Track A `c_<uuidv7>` chat identifier.
  std::string sender_id;                 ///< Canonical `u_<uuidv7>` author identifier.
  int64_t created_at_ms = 0;             ///< Canonical UTC epoch timestamp in milliseconds.
  std::string content_scope = "message"; ///< `"message"` or `"announcement"`.
};

/**
 * @brief Canonical structured plaintext payload encrypted inside Track A & Track B messages.
 */
struct StructuredMessageContent {
  uint32_t content_version = 1;              ///< Schema version (must equal `kCurrentVersion`).
  MessageContentKind kind = MessageContentKind::Text;  ///< Message content kind.
  std::string body;                          ///< UTF-8 text/Markdown body or media caption (<= 64 KiB).
  std::string reply_to_message_id;           ///< Optional canonical `m_<uuidv7>` reply target.
  std::string client_msg_id;                 ///< Optional client idempotency identifier (<= 64 bytes).
  std::vector<MediaAttachment> attachments;  ///< Up to 16 E2EE media attachment descriptors.
  std::vector<MessageMentionInfo> mentions;  ///< Up to 64 principal mentions (group chats only).
  int64_t client_sent_at_ms = 0;             ///< Optional client UTC timestamp in milliseconds.
  bool mention_all = false;                  ///< True for `@all` broadcast mention (group chats only).
  std::optional<ReplyQuoteInfo> reply_quote; ///< Optional E2EE quote preview matching `reply_to_message_id`.
  std::optional<ForwardOrigin> forward_origin; ///< Optional E2EE forward attribution metadata.
  std::optional<GpgSignature> gpg_signature;   ///< Optional detached OpenPGP/GPG authorship signature.
};

/**
 * @brief Serializer, deserializer, and strict validator for `StructuredMessageContent`.
 *
 * @note Thread-safety: All methods are stateless static utilities and safe to invoke
 *       concurrently from any thread.
 */
class MessageContentCodec {
 public:
  /// Current schema version for `MessageContentPayload`.
  static constexpr uint32_t kCurrentVersion = 1;
  /// Maximum UTF-8 body byte length (64 KiB).
  static constexpr size_t kMaxBodyBytes = 64U * 1024U;
  /// Maximum attachments per message.
  static constexpr size_t kMaxAttachments = 16U;
  /// Maximum mentions per message.
  static constexpr size_t kMaxMentions = 64U;
  /// Maximum client_msg_id length in bytes.
  static constexpr size_t kMaxClientMsgIdBytes = 64U;
  /// Maximum sanitized attachment filename length in bytes.
  static constexpr size_t kMaxFilenameBytes = 255U;
  /// Maximum MIME type string length in bytes.
  static constexpr size_t kMaxMimeTypeBytes = 128U;
  /// Maximum UTF-8 reply quote snippet length in bytes.
  static constexpr size_t kMaxQuoteSnippetBytes = 256U;
  /// Maximum ASCII-armored detached PGP signature block length in bytes (16 KiB).
  static constexpr size_t kMaxGpgSignatureBytes = 16U * 1024U;
  /// Maximum ASCII-armored PGP public key block length in bytes (32 KiB).
  static constexpr size_t kMaxGpgPublicKeyBytes = 32U * 1024U;

  /**
   * @brief Validates whether @p fpr is a 40-hex (OpenPGP v4) or 64-hex (v5/v6) fingerprint.
   * @param fpr Candidate hexadecimal fingerprint string (case-insensitive).
   * @return `true` if @p fpr has exact length 40 or 64 and contains only ASCII hex digits.
   */
  static bool is_valid_gpg_fingerprint(std::string_view fpr) noexcept;

  /**
   * @brief Normalizes a validated OpenPGP hex fingerprint to uppercase ASCII.
   * @param fpr Candidate hexadecimal fingerprint string.
   * @return Uppercase normalized fingerprint, or an empty string if invalid.
   */
  static std::string normalize_gpg_fingerprint(std::string_view fpr);

  /**
   * @brief Checks whether @p armored is a bounded ASCII-armored PGP public key block.
   * @param armored Candidate ASCII-armored OpenPGP public key block (<= kMaxGpgPublicKeyBytes).
   * @return `true` if header/footer framing and length bounds are valid, `false` otherwise.
   */
  static bool is_valid_gpg_public_key_armored(std::string_view armored) noexcept;

  /**
   * @brief Checks whether @p armored is a bounded ASCII-armored detached PGP signature block.
   * @param armored Candidate ASCII-armored OpenPGP signature block (<= kMaxGpgSignatureBytes).
   * @return `true` if header/footer framing and length bounds are valid, `false` otherwise.
   */
  static bool is_valid_gpg_signature_armored(std::string_view armored) noexcept;

  /**
   * @brief Produces the deterministic canonical UTF-8 text signed by `gpg --detach-sign --armor`.
   *
   * Binds `content_version`, `kind`, sorted attachment SHA-256 digests, and `body` under
   * the `"teleneko.v1.gpg.content"` domain header so both normal messages and group
   * announcements verify identically across platforms.
   *
   * @param content Message content whose authorship is being signed or verified.
   * @return Deterministic LF-delimited canonical UTF-8 signing document.
   */
  static std::string canonical_gpg_signable_text(const StructuredMessageContent& content);

  /**
   * @brief Produces the context-bound `teleneko.v2.gpg.content` canonical document preventing
   *        cross-chat, cross-sender, cross-timestamp, and cross-scope GPG signature replay.
   *
   * @param content Message content whose authorship is being signed or verified.
   * @param ctx     Chat, sender, timestamp, and scope binding context.
   * @return Deterministic LF-delimited canonical UTF-8 v2 signing document.
   */
  static std::string canonical_gpg_signable_text_v2(const StructuredMessageContent& content,
                                                    const GpgSignContext& ctx);

  /**
   * @brief Validates all schema invariants on @p content.
   *
   * Checks version, kind, body bounds, optional `reply_to_message_id` (`m_*`),
   * `client_msg_id` bounds, attachment counts/digests/filenames, and mention IDs.
   *
   * @param content   Structured message content to validate.
   * @param error_out Optional diagnostic error string on validation failure.
   * @return `true` if @p content is valid; `false` otherwise.
   */
  static bool validate(const StructuredMessageContent& content,
                       std::string* error_out = nullptr) noexcept;

  /**
   * @brief Validates and serializes @p content into canonical Protobuf bytes ready for E2EE.
   *
   * @param content   Structured message content to encode.
   * @param error_out Optional diagnostic error string on validation or serialization failure.
   * @return Serialized payload bytes, or `std::nullopt` on error.
   */
  static std::optional<std::vector<uint8_t>> encode(const StructuredMessageContent& content,
                                                    std::string* error_out = nullptr);

  /**
   * @brief Deserializes and strictly validates Protobuf plaintext bytes into `StructuredMessageContent`.
   *
   * @param bytes     Decrypted E2EE plaintext bytes.
   * @param error_out Optional diagnostic error string on parse or validation failure.
   * @return Validated `StructuredMessageContent`, or `std::nullopt` on error.
   */
  static std::optional<StructuredMessageContent> decode(std::span<const uint8_t> bytes,
                                                        std::string* error_out = nullptr);

  /**
   * @brief Constructs a sanitized forwarded copy of @p original ready to re-encrypt into a target chat.
   *
   * Preserves `kind`, `body`, and `attachments`, strips cross-chat `reply_to_message_id`,
   * `reply_quote`, `mentions`, `mention_all`, and `client_msg_id`, and stamps
   * `forward_origin` with `is_forwarded = true`.
   *
   * @param original              Validated source message content.
   * @param origin_sender_hint    Optional human-readable author hint (truncated to 128 bytes).
   * @param origin_created_at_ms  Original message UTC epoch timestamp in milliseconds.
   * @param forward_sent_at_ms    Timestamp for the newly forwarded message.
   * @return Sanitized `StructuredMessageContent`, or `std::nullopt` if @p original is invalid.
   */
  static std::optional<StructuredMessageContent> build_forwarded_content(
      const StructuredMessageContent& original,
      std::string_view origin_sender_hint,
      int64_t origin_created_at_ms,
      int64_t forward_sent_at_ms);
};

}  // namespace teleneko::shared::protocol

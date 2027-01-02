/**
 * @file message_content_codec.cpp
 * @brief Implementation of MessageContentCodec validation and Protobuf serialization.
 *
 * Enforces strict structural, size, filename-sanitization, identifier-prefix, and
 * OpenPGP armor/fingerprint invariants on both encode and decode paths so untrusted
 * decrypted payloads cannot inject path-traversal filenames, malformed entity IDs,
 * or oversized structures into client UIs.
 */

#include "teleneko/shared/protocol/message_content_codec.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

#include "message_content.pb.h"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/media/media_sha256_path.hpp"

namespace teleneko::shared::protocol {

namespace {

/// Helper writing an optional diagnostic string and returning `false` for concise validation guards.
bool set_error(std::string* error_out, const char* msg) noexcept {
  if (error_out != nullptr) {
    *error_out = msg;
  }
  return false;
}

/// Validates a display filename against directory traversal (`.`, `..`, `/`, `\`) and ASCII control chars.
bool is_safe_filename(const std::string& name) noexcept {
  if (name.empty() || name.size() > MessageContentCodec::kMaxFilenameBytes) {
    return false;
  }
  if (name == "." || name == "..") {
    return false;
  }
  for (const char ch : name) {
    const auto u = static_cast<unsigned char>(ch);
    if (ch == '/' || ch == '\\' || u < 0x20U || u == 0x7FU) {
      return false;
    }
  }
  return true;
}

}  // namespace

bool MessageContentCodec::is_valid_gpg_fingerprint(std::string_view fpr) noexcept {
  if (fpr.size() != 40U && fpr.size() != 64U) {
    return false;
  }
  for (const char ch : fpr) {
    if (!std::isxdigit(static_cast<unsigned char>(ch))) {
      return false;
    }
  }
  return true;
}

std::string MessageContentCodec::normalize_gpg_fingerprint(std::string_view fpr) {
  std::string out(fpr);
  for (char& ch : out) {
    ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
  }
  return out;
}

bool MessageContentCodec::is_valid_gpg_public_key_armored(std::string_view armored) noexcept {
  if (armored.empty() || armored.size() > kMaxGpgPublicKeyBytes) {
    return false;
  }
  static constexpr std::string_view kBegin = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
  static constexpr std::string_view kEnd = "-----END PGP PUBLIC KEY BLOCK-----";
  const size_t begin_pos = armored.find(kBegin);
  const size_t end_pos = armored.find(kEnd);
  return begin_pos != std::string_view::npos && end_pos != std::string_view::npos &&
         end_pos > begin_pos;
}

bool MessageContentCodec::is_valid_gpg_signature_armored(std::string_view armored) noexcept {
  if (armored.empty() || armored.size() > kMaxGpgSignatureBytes) {
    return false;
  }
  static constexpr std::string_view kBegin = "-----BEGIN PGP SIGNATURE-----";
  static constexpr std::string_view kEnd = "-----END PGP SIGNATURE-----";
  const size_t begin_pos = armored.find(kBegin);
  const size_t end_pos = armored.find(kEnd);
  return begin_pos != std::string_view::npos && end_pos != std::string_view::npos &&
         end_pos > begin_pos;
}

std::string MessageContentCodec::canonical_gpg_signable_text(
    const StructuredMessageContent& content) {
  // Deterministic LF-normalized canonical document signed by external GPG keys.
  std::string out = "teleneko.v1.gpg.content\n";
  out += "version=" + std::to_string(content.content_version) + "\n";
  out += "kind=" + std::to_string(static_cast<uint32_t>(content.kind)) + "\n";
  std::vector<std::string> shas;
  shas.reserve(content.attachments.size());
  for (const auto& att : content.attachments) {
    shas.push_back(att.sha256_hex);
  }
  std::sort(shas.begin(), shas.end());
  for (const auto& sha : shas) {
    out += "attachment=" + sha + "\n";
  }
  out += "\n";
  out += content.body;
  return out;
}

std::string MessageContentCodec::canonical_gpg_signable_text_v2(
    const StructuredMessageContent& content,
    const GpgSignContext& ctx) {
  // Context-bound v2 signing document: binds scope, chat_id, sender_id, and created_at_ms
  // alongside content fields to prevent cross-chat or cross-scope GPG signature replay.
  std::string out = "teleneko.v2.gpg.content\n";
  out += "scope=" + (ctx.content_scope.empty() ? std::string("message") : ctx.content_scope) + "\n";
  out += "chat_id=" + ctx.chat_id + "\n";
  out += "sender_id=" + ctx.sender_id + "\n";
  out += "created_at_ms=" + std::to_string(ctx.created_at_ms) + "\n";
  out += "version=" + std::to_string(content.content_version) + "\n";
  out += "kind=" + std::to_string(static_cast<uint32_t>(content.kind)) + "\n";
  // Sort attachment digests lexicographically so signature verification is order-independent.
  std::vector<std::string> shas;
  shas.reserve(content.attachments.size());
  for (const auto& att : content.attachments) {
    shas.push_back(att.sha256_hex);
  }
  std::sort(shas.begin(), shas.end());
  for (const auto& sha : shas) {
    out += "attachment=" + sha + "\n";
  }
  out += "\n";
  out += content.body;
  return out;
}

bool MessageContentCodec::validate(const StructuredMessageContent& content,
                                   std::string* error_out) noexcept {
  if (content.content_version != kCurrentVersion) {
    return set_error(error_out, "unsupported message content_version");
  }
  if (content.kind == MessageContentKind::Unspecified ||
      static_cast<uint8_t>(content.kind) > static_cast<uint8_t>(MessageContentKind::SystemNotice)) {
    return set_error(error_out, "invalid message content kind");
  }
  if (content.body.size() > kMaxBodyBytes) {
    return set_error(error_out, "message body exceeds 64 KiB limit");
  }
  if (content.kind == MessageContentKind::Media && content.attachments.empty()) {
    return set_error(error_out, "media message must contain at least one attachment");
  }
  if ((content.kind == MessageContentKind::Text ||
       content.kind == MessageContentKind::Markdown ||
       content.kind == MessageContentKind::SystemNotice) &&
      content.body.empty() && content.attachments.empty()) {
    return set_error(error_out, "message body and attachments cannot both be empty");
  }
  if (!content.reply_to_message_id.empty()) {
    const auto parsed = identity::PrefixedUuidV7::parse(content.reply_to_message_id);
    if (!parsed.has_value() || parsed->prefix() != identity::EntityPrefix::Message) {
      return set_error(error_out, "reply_to_message_id must be a valid m_<uuidv7>");
    }
  }
  if (content.client_msg_id.size() > kMaxClientMsgIdBytes) {
    return set_error(error_out, "client_msg_id exceeds 64 bytes");
  }
  if (content.attachments.size() > kMaxAttachments) {
    return set_error(error_out, "attachment count exceeds maximum of 16");
  }
  for (const auto& att : content.attachments) {
    if (!media::is_valid_sha256_hex(att.sha256_hex)) {
      return set_error(error_out, "attachment sha256_hex must be 64 lowercase hex characters");
    }
    if (!is_safe_filename(att.filename)) {
      return set_error(error_out, "attachment filename is empty, too long, or contains unsafe characters");
    }
    if (att.mime_type.size() > kMaxMimeTypeBytes) {
      return set_error(error_out, "attachment mime_type exceeds 128 bytes");
    }
  }
  if (content.mentions.size() > kMaxMentions) {
    return set_error(error_out, "mention count exceeds maximum of 64");
  }
  for (const auto& mention : content.mentions) {
    const auto parsed = identity::PrefixedUuidV7::parse(mention.principal_id);
    if (!parsed.has_value() ||
        (parsed->prefix() != identity::EntityPrefix::User &&
         parsed->prefix() != identity::EntityPrefix::Guest)) {
      return set_error(error_out, "mention principal_id must be a valid u_<uuidv7> or g_<uuidv7>");
    }
    if (mention.display_label.size() > 128U) {
      return set_error(error_out, "mention display_label exceeds 128 bytes");
    }
  }
  if (content.reply_quote.has_value()) {
    const auto& rq = *content.reply_quote;
    const auto parsed_msg = identity::PrefixedUuidV7::parse(rq.target_message_id);
    if (!parsed_msg.has_value() || parsed_msg->prefix() != identity::EntityPrefix::Message) {
      return set_error(error_out, "reply_quote.target_message_id must be a valid m_<uuidv7>");
    }
    if (!content.reply_to_message_id.empty() &&
        content.reply_to_message_id != rq.target_message_id) {
      return set_error(error_out, "reply_quote.target_message_id must match reply_to_message_id");
    }
    const auto parsed_sender = identity::PrefixedUuidV7::parse(rq.target_sender_id);
    if (!parsed_sender.has_value() ||
        (parsed_sender->prefix() != identity::EntityPrefix::User &&
         parsed_sender->prefix() != identity::EntityPrefix::Guest)) {
      return set_error(error_out, "reply_quote.target_sender_id must be a valid u_<uuidv7> or g_<uuidv7>");
    }
    if (rq.snippet.size() > kMaxQuoteSnippetBytes) {
      return set_error(error_out, "reply_quote.snippet exceeds 256 bytes");
    }
  }
  if (content.forward_origin.has_value()) {
    if (content.forward_origin->origin_sender_hint.size() > 128U) {
      return set_error(error_out, "forward_origin.origin_sender_hint exceeds 128 bytes");
    }
  }
  if (content.gpg_signature.has_value()) {
    if (!is_valid_gpg_fingerprint(content.gpg_signature->key_fingerprint)) {
      return set_error(error_out, "gpg_signature.key_fingerprint must be 40 or 64 hex characters");
    }
    if (!is_valid_gpg_signature_armored(content.gpg_signature->armored_signature)) {
      return set_error(error_out, "gpg_signature.armored_signature must be a valid PGP signature block (<= 16 KiB)");
    }
  }
  return true;
}

std::optional<std::vector<uint8_t>> MessageContentCodec::encode(
    const StructuredMessageContent& content,
    std::string* error_out) {
  if (!validate(content, error_out)) {
    return std::nullopt;
  }

  teleneko::proto::content::MessageContentPayload pb;
  pb.set_content_version(content.content_version);
  pb.set_kind(static_cast<teleneko::proto::content::MessageContentKind>(content.kind));
  pb.set_body(content.body);
  pb.set_reply_to_message_id(content.reply_to_message_id);
  pb.set_client_msg_id(content.client_msg_id);
  pb.set_client_sent_at_ms(content.client_sent_at_ms);
  pb.set_mention_all(content.mention_all);
  if (content.reply_quote.has_value()) {
    auto* rq = pb.mutable_reply_quote();
    rq->set_target_message_id(content.reply_quote->target_message_id);
    rq->set_target_sender_id(content.reply_quote->target_sender_id);
    rq->set_snippet(content.reply_quote->snippet);
  }
  if (content.forward_origin.has_value()) {
    auto* fo = pb.mutable_forward_origin();
    fo->set_is_forwarded(content.forward_origin->is_forwarded);
    fo->set_origin_sender_hint(content.forward_origin->origin_sender_hint);
    fo->set_origin_created_at_ms(content.forward_origin->origin_created_at_ms);
  }
  if (content.gpg_signature.has_value()) {
    auto* gs = pb.mutable_gpg_signature();
    gs->set_key_fingerprint(normalize_gpg_fingerprint(content.gpg_signature->key_fingerprint));
    gs->set_armored_signature(content.gpg_signature->armored_signature);
  }

  for (const auto& att : content.attachments) {
    auto* out_att = pb.add_attachments();
    out_att->set_sha256_hex(att.sha256_hex);
    out_att->set_file_key(att.file_key.data(), att.file_key.size());
    out_att->set_file_nonce(att.file_nonce.data(), att.file_nonce.size());
    out_att->set_filename(att.filename);
    out_att->set_mime_type(att.mime_type);
    out_att->set_size_bytes(att.size_bytes);
    out_att->set_width(att.width);
    out_att->set_height(att.height);
  }
  for (const auto& mention : content.mentions) {
    auto* out_m = pb.add_mentions();
    out_m->set_principal_id(mention.principal_id);
    out_m->set_display_label(mention.display_label);
  }

  std::string serialized;
  if (!pb.SerializeToString(&serialized)) {
    set_error(error_out, "failed to serialize MessageContentPayload protobuf");
    return std::nullopt;
  }
  return std::vector<uint8_t>(serialized.begin(), serialized.end());
}

std::optional<StructuredMessageContent> MessageContentCodec::decode(
    std::span<const uint8_t> bytes,
    std::string* error_out) {
  teleneko::proto::content::MessageContentPayload pb;
  // Pre-parse size guard prevents pathological Protobuf allocations on malformed/fuzzed buffers.
  if (bytes.size() > static_cast<size_t>(1024U * 1024U)) {
    set_error(error_out, "encoded MessageContentPayload exceeds 1 MiB safety cap");
    return std::nullopt;
  }
  if (!pb.ParseFromArray(bytes.data(), static_cast<int>(bytes.size()))) {
    set_error(error_out, "failed to parse MessageContentPayload protobuf");
    return std::nullopt;
  }

  StructuredMessageContent out;
  out.content_version = pb.content_version();
  out.kind = static_cast<MessageContentKind>(pb.kind());
  out.body = pb.body();
  out.reply_to_message_id = pb.reply_to_message_id();
  out.client_msg_id = pb.client_msg_id();
  out.client_sent_at_ms = pb.client_sent_at_ms();
  out.mention_all = pb.mention_all();
  if (pb.has_reply_quote()) {
    out.reply_quote = ReplyQuoteInfo{
        .target_message_id = pb.reply_quote().target_message_id(),
        .target_sender_id = pb.reply_quote().target_sender_id(),
        .snippet = pb.reply_quote().snippet(),
    };
  }
  if (pb.has_forward_origin()) {
    out.forward_origin = ForwardOrigin{
        .is_forwarded = pb.forward_origin().is_forwarded(),
        .origin_sender_hint = pb.forward_origin().origin_sender_hint(),
        .origin_created_at_ms = pb.forward_origin().origin_created_at_ms(),
    };
  }
  if (pb.has_gpg_signature()) {
    out.gpg_signature = GpgSignature{
        .key_fingerprint = pb.gpg_signature().key_fingerprint(),
        .armored_signature = pb.gpg_signature().armored_signature(),
    };
  }

  out.attachments.reserve(static_cast<size_t>(pb.attachments_size()));
  for (const auto& att : pb.attachments()) {
    // Enforce exact XChaCha20-Poly1305 key (32B) and nonce (24B) widths before memcpy.
    if (att.file_key().size() != 32U || att.file_nonce().size() != 24U) {
      set_error(error_out, "attachment file_key must be 32 bytes and file_nonce must be 24 bytes");
      return std::nullopt;
    }
    MediaAttachment item;
    item.sha256_hex = att.sha256_hex();
    std::memcpy(item.file_key.data(), att.file_key().data(), 32U);
    std::memcpy(item.file_nonce.data(), att.file_nonce().data(), 24U);
    item.filename = att.filename();
    item.mime_type = att.mime_type();
    item.size_bytes = att.size_bytes();
    item.width = att.width();
    item.height = att.height();
    out.attachments.push_back(std::move(item));
  }

  out.mentions.reserve(static_cast<size_t>(pb.mentions_size()));
  for (const auto& mention : pb.mentions()) {
    out.mentions.push_back(MessageMentionInfo{
        .principal_id = mention.principal_id(),
        .display_label = mention.display_label(),
    });
  }

  if (!validate(out, error_out)) {
    return std::nullopt;
  }
  return out;
}

std::optional<StructuredMessageContent> MessageContentCodec::build_forwarded_content(
    const StructuredMessageContent& original,
    std::string_view origin_sender_hint,
    int64_t origin_created_at_ms,
    int64_t forward_sent_at_ms) {
  if (!validate(original, nullptr)) {
    return std::nullopt;
  }
  StructuredMessageContent fwd;
  fwd.content_version = kCurrentVersion;
  fwd.kind = original.kind;
  fwd.body = original.body;
  fwd.attachments = original.attachments;
  fwd.client_sent_at_ms = forward_sent_at_ms;
  // Strip cross-chat reply pointers, quote snippets, and group mentions to prevent
  // stale references or unintended @all / @user notifications in the destination chat.
  std::string hint(origin_sender_hint);
  if (hint.size() > 128U) {
    hint.resize(128U);
  }
  fwd.forward_origin = ForwardOrigin{
      .is_forwarded = true,
      .origin_sender_hint = std::move(hint),
      .origin_created_at_ms = origin_created_at_ms,
  };
  if (!validate(fwd, nullptr)) {
    return std::nullopt;
  }
  return fwd;
}

}  // namespace teleneko::shared::protocol

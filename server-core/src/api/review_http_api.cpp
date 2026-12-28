/**
 * @file review_http_api.cpp
 * @brief Implementation of the controlled Track A audit review HTTP API.
 *
 * Enforces router-level Track B (`s_*`) rejection with HTTP 403, RBAC
 * `TriggerAuditReview` authorization, immutable `audit_logs` recording on
 * every access, and ciphertext-only responses (offline `TAK_priv` decryption).
 */
#include "teleneko/server/api/review_http_api.hpp"

#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"

namespace teleneko::server::api {

using shared::identity::EntityPrefix;
using shared::identity::PermissionBit;
using shared::identity::PrefixedUuidV7;
using shared::identity::has_permission;

namespace {

// Encodes raw binary ciphertext/nonce/DEK bytes as lowercase hex for JSON transport.
std::string bytes_to_hex(const std::vector<uint8_t>& data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (uint8_t b : data) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

}  // namespace

ReviewHttpApi::ReviewHttpApi(storage::ITrackAStore& store, track_a::TrackAChatService& track_a)
    : store_(store), track_a_(track_a) {}

HttpApiResponse ReviewHttpApi::handle_get_retained_message(std::string_view reviewer_user_id,
                                                           std::string_view chat_id,
                                                           std::string_view message_id,
                                                           int64_t now_ms) {
  // Router-level hard isolation: any s_<uuidv7> query returns 403 Forbidden immediately.
  if (chat_id.rfind("s_", 0) == 0 ||
      PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::SecretB).has_value()) {
    return HttpApiResponse{403, {{"error", "Track B sessions (s_*) are strictly excluded from review API"}}};
  }

  // Validate Track A prefixed UUIDv7 identifiers before hitting storage.
  if (!PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::ChatA).has_value() ||
      !PrefixedUuidV7::parse_expecting(message_id, EntityPrefix::Message).has_value()) {
    return HttpApiResponse{400, {{"error", "invalid Track A chat_id or message_id"}}};
  }

  // Require active chat membership with explicit TriggerAuditReview RBAC permission.
  const auto member = store_.find_chat_member(chat_id, reviewer_user_id);
  if (!member.ok() || member.value->join_state != "active" ||
      !has_permission(member.value->permission_mask, PermissionBit::TriggerAuditReview)) {
    return HttpApiResponse{403, {{"error", "reviewer lacks TriggerAuditReview permission"}}};
  }

  // Fetch the sealed retained copy from messages_retained (never exposed to normal sync).
  const auto retained = store_.fetch_retained_message(chat_id, message_id);
  if (!retained.ok()) {
    return HttpApiResponse{404, {{"error", "retained message not found"}}};
  }

  // Mandatory immutable audit_logs record on every controlled review retrieval.
  (void)track_a_.record_audit_event(
      reviewer_user_id, "admin", "REVIEW_API_FETCH_RETAINED",
      std::string(chat_id), std::string(message_id),
      "{\"recall_event_id\":\"" + retained.value->recall_event_id + "\"}", now_ms);

  // Returns encrypted envelope only; decryption requires offline TAK_priv.
  return HttpApiResponse{
      200,
      {
          {"message_id", retained.value->message_id},
          {"chat_id", retained.value->chat_id},
          {"recall_event_id", retained.value->recall_event_id},
          {"sender_id", retained.value->sender_id},
          {"epoch", retained.value->epoch},
          {"audit_key_version", retained.value->audit_key_version},
          {"ciphertext_hex", bytes_to_hex(retained.value->ciphertext)},
          {"content_nonce_hex", bytes_to_hex(retained.value->content_nonce)},
          {"wrapped_dek_audit_hex", bytes_to_hex(retained.value->wrapped_dek_audit)},
      },
  };
}

HttpApiResponse ReviewHttpApi::handle_get_latest_checkpoint(std::string_view reviewer_user_id,
                                                            std::string_view chat_id,
                                                            int64_t now_ms) {
  // Router-level hard isolation: reject Track B session IDs immediately without storage access.
  if (chat_id.rfind("s_", 0) == 0 ||
      PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::SecretB).has_value()) {
    return HttpApiResponse{403, {{"error", "Track B sessions (s_*) are strictly excluded from review API"}}};
  }
  if (!PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::ChatA).has_value()) {
    return HttpApiResponse{400, {{"error", "invalid Track A chat_id"}}};
  }

  const auto ckpt = store_.latest_checkpoint(chat_id);
  if (!ckpt.ok() || !ckpt.value->has_value()) {
    return HttpApiResponse{404, {{"error", "no checkpoint found"}}};
  }

  // Record checkpoint inspection in the tamper-evident audit chain.
  (void)track_a_.record_audit_event(
      reviewer_user_id, "admin", "REVIEW_API_FETCH_CHECKPOINT",
      std::string(chat_id), (*ckpt.value)->checkpoint_id, "{}", now_ms);

  return HttpApiResponse{
      200,
      {
          {"checkpoint_id", (*ckpt.value)->checkpoint_id},
          {"chat_id", (*ckpt.value)->chat_id},
          {"checkpoint_seq", (*ckpt.value)->checkpoint_seq},
          {"epoch", (*ckpt.value)->epoch},
          {"range_start_seq", (*ckpt.value)->range_start_seq},
          {"range_end_seq", (*ckpt.value)->range_end_seq},
      },
  };
}

}  // namespace teleneko::server::api

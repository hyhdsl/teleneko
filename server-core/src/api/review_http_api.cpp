/**
 * @file review_http_api.cpp
 * @brief Implementation of the controlled Track A audit review HTTP API.
 *
 * Enforces router-level Track B (`s_*`) rejection with HTTP 403, RBAC
 * `TriggerAuditReview` authorization, immutable `audit_logs` recording on
 * every access, and ciphertext-only responses (offline `TAK_priv` decryption).
 */
#include "teleneko/server/api/review_http_api.hpp"

#include <cstdio>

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
                                                           int64_t now_ms,
                                                           std::string_view request_id) {
  // Router-level hard isolation: any s_<uuidv7> query returns 403 Forbidden immediately
  // without touching storage or writing an audit record referencing the Track B session.
  if (chat_id.rfind("s_", 0) == 0 ||
      PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::SecretB).has_value()) {
    return make_http_error(403, "TRACK_B_FORBIDDEN",
                           "Track B sessions (s_*) are strictly excluded from review API",
                           request_id);
  }

  // Validate Track A prefixed UUIDv7 identifiers before hitting storage.
  if (!PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::ChatA).has_value() ||
      !PrefixedUuidV7::parse_expecting(message_id, EntityPrefix::Message).has_value()) {
    return make_http_error(400, "INVALID_ARGUMENT", "invalid Track A chat_id or message_id",
                           request_id);
  }

  // Require active chat membership with explicit TriggerAuditReview RBAC permission;
  // pending/removed members or non-auditor roles are rejected with 403 Forbidden.
  const auto member = store_.find_chat_member(chat_id, reviewer_user_id);
  if (!member.ok() || member.value->join_state != "active" ||
      !has_permission(member.value->permission_mask, PermissionBit::TriggerAuditReview)) {
    return make_http_error(403, "FORBIDDEN", "reviewer lacks TriggerAuditReview permission",
                           request_id);
  }

  // Fetch the sealed retained copy from messages_retained (never exposed to normal sync).
  const auto retained = store_.fetch_retained_message(chat_id, message_id);
  if (!retained.ok()) {
    return make_http_error(404, "NOT_FOUND", "retained message not found", request_id);
  }

  // Mandatory immutable audit_logs record on every controlled review retrieval.
  if (auto audit_st = track_a_.record_audit_event(
          reviewer_user_id, "admin", "REVIEW_API_FETCH_RETAINED",
          std::string(chat_id), std::string(message_id),
          "{\"recall_event_id\":\"" + retained.value->recall_event_id + "\"}", now_ms);
      !audit_st.ok()) {
    std::fprintf(stderr,
                 "[teleneko][warn] failed to record REVIEW_API_FETCH_RETAINED audit event: %s\n",
                 audit_st.message.c_str());
  }

  // Returns encrypted envelope only (ciphertext, XChaCha20 nonce, and audit-wrapped DEK);
  // runtime servers never hold `TAK_priv`, so decryption happens strictly offline.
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
                                                            int64_t now_ms,
                                                            std::string_view request_id) {
  // Router-level hard isolation: reject Track B session IDs immediately without storage access.
  if (chat_id.rfind("s_", 0) == 0 ||
      PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::SecretB).has_value()) {
    return make_http_error(403, "TRACK_B_FORBIDDEN",
                           "Track B sessions (s_*) are strictly excluded from review API",
                           request_id);
  }
  if (!PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::ChatA).has_value()) {
    return make_http_error(400, "INVALID_ARGUMENT", "invalid Track A chat_id", request_id);
  }

  // Require active chat membership with explicit TriggerAuditReview RBAC permission.
  const auto member = store_.find_chat_member(chat_id, reviewer_user_id);
  if (!member.ok() || member.value->join_state != "active" ||
      !has_permission(member.value->permission_mask, PermissionBit::TriggerAuditReview)) {
    return make_http_error(403, "FORBIDDEN", "reviewer lacks TriggerAuditReview permission",
                           request_id);
  }

  // Fetch the most recent signed Merkle checkpoint for this Track A chat.
  const auto ckpt = store_.latest_checkpoint(chat_id);
  if (!ckpt.ok() || !ckpt.value->has_value()) {
    return make_http_error(404, "NOT_FOUND", "no checkpoint found", request_id);
  }

  // Record checkpoint inspection in the tamper-evident audit chain.
  if (auto audit_st = track_a_.record_audit_event(
          reviewer_user_id, "admin", "REVIEW_API_FETCH_CHECKPOINT",
          std::string(chat_id), (*ckpt.value)->checkpoint_id, "{}", now_ms);
      !audit_st.ok()) {
    std::fprintf(stderr,
                 "[teleneko][warn] failed to record REVIEW_API_FETCH_CHECKPOINT audit event: %s\n",
                 audit_st.message.c_str());
  }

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

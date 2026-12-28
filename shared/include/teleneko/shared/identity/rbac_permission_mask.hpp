#pragma once

#include <cstdint>
#include <string_view>

#include "teleneko/shared/identity/prefixed_uuidv7.hpp"

namespace teleneko::shared::identity {

// Track A role hierarchy: Owner > Admin > Moderator > Member > Guest.
// Guests (g_<uuidv7>) are strictly prohibited from holding Moderator/Admin/Owner roles.
enum class ChatRole : uint8_t {
  Guest = 1,
  Member = 2,
  Moderator = 3,
  Admin = 4,
  Owner = 5,
};

// Fine-grained RBAC bitmask for Track A chats.
enum class PermissionBit : uint64_t {
  None = 0ULL,
  SendMessage = 1ULL << 0,
  UploadMedia = 1ULL << 1,
  PinMessage = 1ULL << 2,
  RecallAnyMessage = 1ULL << 3,
  UpdateAnnouncement = 1ULL << 4,
  InviteMembers = 1ULL << 5,
  ApproveJoinRequests = 1ULL << 6,
  KickMembers = 1ULL << 7,
  ManageRetentionOverride = 1ULL << 8,
  ManageRoles = 1ULL << 9,
  TriggerAuditReview = 1ULL << 10,
};

constexpr uint64_t to_mask(PermissionBit bit) noexcept { return static_cast<uint64_t>(bit); }

constexpr uint64_t default_permission_mask(ChatRole role) noexcept {
  switch (role) {
    case ChatRole::Guest:
      return to_mask(PermissionBit::SendMessage);
    case ChatRole::Member:
      return to_mask(PermissionBit::SendMessage) | to_mask(PermissionBit::UploadMedia);
    case ChatRole::Moderator:
      return default_permission_mask(ChatRole::Member) | to_mask(PermissionBit::PinMessage) |
             to_mask(PermissionBit::RecallAnyMessage) | to_mask(PermissionBit::KickMembers) |
             to_mask(PermissionBit::ApproveJoinRequests);
    case ChatRole::Admin:
      return default_permission_mask(ChatRole::Moderator) |
             to_mask(PermissionBit::UpdateAnnouncement) | to_mask(PermissionBit::InviteMembers) |
             to_mask(PermissionBit::ManageRetentionOverride) |
             to_mask(PermissionBit::TriggerAuditReview);
    case ChatRole::Owner:
      return default_permission_mask(ChatRole::Admin) | to_mask(PermissionBit::ManageRoles);
  }
  return 0ULL;
}

// Enforces invariant: guest principals (g_*) can NEVER obtain administrative roles or privileges.
constexpr bool is_role_allowed_for_principal(EntityPrefix principal_prefix,
                                             ChatRole role) noexcept {
  if (principal_prefix == EntityPrefix::Guest) {
    return role == ChatRole::Guest;
  }
  return principal_prefix == EntityPrefix::User;
}

constexpr uint64_t sanitize_permissions_for_principal(EntityPrefix principal_prefix,
                                                      uint64_t requested_mask) noexcept {
  if (principal_prefix == EntityPrefix::Guest) {
    return requested_mask & (to_mask(PermissionBit::SendMessage) |
                             to_mask(PermissionBit::UploadMedia));
  }
  return requested_mask;
}

constexpr bool has_permission(uint64_t mask, PermissionBit bit) noexcept {
  return (mask & to_mask(bit)) != 0ULL;
}

constexpr std::string_view role_to_string(ChatRole role) noexcept {
  switch (role) {
    case ChatRole::Guest:
      return "guest";
    case ChatRole::Member:
      return "member";
    case ChatRole::Moderator:
      return "moderator";
    case ChatRole::Admin:
      return "admin";
    case ChatRole::Owner:
      return "owner";
  }
  return "unknown";
}

}  // namespace teleneko::shared::identity

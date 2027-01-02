/**
 * @file rbac_permission_mask.hpp
 * @brief Role-based access control (RBAC) hierarchy and bitmask helpers for Track A chats.
 *
 * Defines the five-tier Track A role lattice (`Owner > Admin > Moderator > Member > Guest`),
 * fine-grained 64-bit permission flags, and compile-time/runtime security invariants that
 * prevent guest principals (`g_*`) from ever holding administrative roles or privileges.
 *
 * @note Security invariant: Moderation and role-management actions require both the
 *       corresponding PermissionBit and strict rank dominance (`role_rank(actor) > role_rank(target)`).
 * @note Thread-safety: Header-only pure `constexpr` functions with no mutable global state;
 *       inherently thread-safe.
 */

#pragma once

#include <cstdint>
#include <string_view>

#include "teleneko/shared/identity/prefixed_uuidv7.hpp"

namespace teleneko::shared::identity {

/**
 * @brief Ordered Track A chat role hierarchy: `Owner > Admin > Moderator > Member > Guest`.
 *
 * Numeric values increase strictly with privilege level so roles can be compared directly.
 * Security invariant: Guest principals (`g_<uuidv7>`) are strictly prohibited from holding
 * `Member`, `Moderator`, `Admin`, or `Owner` roles (see is_role_allowed_for_principal()).
 */
enum class ChatRole : uint8_t {
  Guest = 1,      ///< Unregistered guest participant with minimal messaging capability.
  Member = 2,     ///< Registered user with standard messaging and media upload rights.
  Moderator = 3,  ///< Can pin/recall messages, kick members, and approve join requests.
  Admin = 4,      ///< Can manage announcements, invites, retention overrides, and audit reviews.
  Owner = 5,      ///< Full chat control, including role assignment (`ManageRoles`).
};

/**
 * @brief Fine-grained 64-bit RBAC permission flags for Track A chats.
 *
 * Stored as a bitmask in persistence and wire frames; bits 15..63 are reserved for future use.
 */
enum class PermissionBit : uint64_t {
  None = 0ULL,                         ///< No permissions granted.
  SendMessage = 1ULL << 0,             ///< Post messages to the chat.
  UploadMedia = 1ULL << 1,             ///< Upload media blobs associated with the chat.
  PinMessage = 1ULL << 2,              ///< Pin or unpin chat messages.
  RecallAnyMessage = 1ULL << 3,        ///< Recall messages authored by lower-privileged participants.
  UpdateAnnouncement = 1ULL << 4,      ///< Edit the chat announcement banner.
  InviteMembers = 1ULL << 5,           ///< Create invites or add lower-privileged members.
  ApproveJoinRequests = 1ULL << 6,     ///< Reserved: approve or reject join requests.
  KickMembers = 1ULL << 7,             ///< Remove lower-privileged participants.
  ManageRetentionOverride = 1ULL << 8, ///< Modify chat-level message retention overrides.
  ManageRoles = 1ULL << 9,             ///< Promote, demote, or alter lower-privileged roles (up to Admin).
  TriggerAuditReview = 1ULL << 10,     ///< Initiate Track A audit log / Merkle review actions.
  MuteMembers = 1ULL << 11,            ///< Temporarily mute or unmute lower-privileged participants.
  ManageChatProfile = 1ULL << 12,      ///< Modify chat metadata such as chat title (`rename_chat`).
  ManageChatPolicy = 1ULL << 13,       ///< Modify non-retention L2 chat policies (slow mode, @all, guests, media, invites).
  ArchiveChat = 1ULL << 14,            ///< Soft-delete (archive / unarchive) a Track A chat (Owner-only).
};

/**
 * @brief Returns the strictly ordered numeric hierarchy rank for a Track A ChatRole.
 *
 * Higher rank strictly dominates lower rank: `Owner (5) > Admin (4) > Moderator (3) > Member (2) > Guest (1)`.
 *
 * @param role Target Track A chat role.
 * @return Numeric hierarchy rank (`1..5`), or `0` if invalid.
 */
constexpr uint8_t role_rank(ChatRole role) noexcept {
  switch (role) {
    case ChatRole::Guest:
      return 1U;
    case ChatRole::Member:
      return 2U;
    case ChatRole::Moderator:
      return 3U;
    case ChatRole::Admin:
      return 4U;
    case ChatRole::Owner:
      return 5U;
  }
  return 0U;
}

/**
 * @brief Converts a single PermissionBit enumerator into its raw 64-bit mask value.
 * @param bit Permission flag to convert.
 * @return Underlying `uint64_t` bitmask.
 */
constexpr uint64_t to_mask(PermissionBit bit) noexcept { return static_cast<uint64_t>(bit); }

/**
 * @brief Returns the default cumulative permission bitmask for a given ChatRole.
 *
 * Each tier strictly extends the default bitmask of the tier directly beneath it.
 *
 * @param role Target Track A chat role.
 * @return Bitwise OR of all default PermissionBit flags for @p role, or `0` if invalid.
 */
constexpr uint64_t default_permission_mask(ChatRole role) noexcept {
  switch (role) {
    case ChatRole::Guest:
      return to_mask(PermissionBit::SendMessage);
    case ChatRole::Member:
      return to_mask(PermissionBit::SendMessage) | to_mask(PermissionBit::UploadMedia);
    case ChatRole::Moderator:
      return default_permission_mask(ChatRole::Member) | to_mask(PermissionBit::PinMessage) |
             to_mask(PermissionBit::RecallAnyMessage) | to_mask(PermissionBit::KickMembers) |
             to_mask(PermissionBit::ApproveJoinRequests) | to_mask(PermissionBit::MuteMembers);
    case ChatRole::Admin:
      return default_permission_mask(ChatRole::Moderator) |
             to_mask(PermissionBit::UpdateAnnouncement) | to_mask(PermissionBit::InviteMembers) |
             to_mask(PermissionBit::ManageRetentionOverride) |
             to_mask(PermissionBit::TriggerAuditReview) |
             to_mask(PermissionBit::ManageChatProfile) |
             to_mask(PermissionBit::ManageChatPolicy);
    case ChatRole::Owner:
      return default_permission_mask(ChatRole::Admin) | to_mask(PermissionBit::ManageRoles) |
             to_mask(PermissionBit::ArchiveChat);
  }
  return 0ULL;
}

/**
 * @brief Enforces the principal-to-role security invariant.
 *
 * Guest principals (`EntityPrefix::Guest`) may only hold `ChatRole::Guest`; registered users
 * (`EntityPrefix::User`) may hold any role; all other entity prefixes are rejected.
 *
 * @param principal_prefix EntityPrefix of the candidate principal identifier.
 * @param role Candidate ChatRole to assign or validate.
 * @return `true` if the combination is permitted, `false` otherwise.
 */
constexpr bool is_role_allowed_for_principal(EntityPrefix principal_prefix,
                                             ChatRole role) noexcept {
  if (principal_prefix == EntityPrefix::Guest) {
    return role == ChatRole::Guest;
  }
  return principal_prefix == EntityPrefix::User;
}

/**
 * @brief Clamps a requested permission bitmask to the maximum capabilities allowed for a principal.
 *
 * For guest principals (`EntityPrefix::Guest`), strips all media, moderation, and administrative
 * bits, retaining at most `SendMessage`. For non-guest principals, returns the mask unchanged.
 *
 * @param principal_prefix EntityPrefix of the principal.
 * @param requested_mask Desired 64-bit permission mask.
 * @return Sanitized 64-bit permission mask obeying principal capability bounds.
 */
constexpr uint64_t sanitize_permissions_for_principal(EntityPrefix principal_prefix,
                                                      uint64_t requested_mask) noexcept {
  if (principal_prefix == EntityPrefix::Guest) {
    return requested_mask & to_mask(PermissionBit::SendMessage);
  }
  return requested_mask;
}

/**
 * @brief Tests whether a specific PermissionBit is set in a 64-bit permission mask.
 * @param mask Effective 64-bit permission bitmask.
 * @param bit Permission flag to test.
 * @return `true` if @p bit is present in @p mask, `false` otherwise.
 */
constexpr bool has_permission(uint64_t mask, PermissionBit bit) noexcept {
  return (mask & to_mask(bit)) != 0ULL;
}

/**
 * @brief Returns the canonical lowercase string name for a ChatRole (for logs and wire JSON).
 * @param role Role enumerator.
 * @return Static string view (`"guest"`, `"member"`, `"moderator"`, `"admin"`, `"owner"`,
 *         or `"unknown"`).
 */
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

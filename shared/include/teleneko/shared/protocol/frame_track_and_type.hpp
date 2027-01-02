/**
 * @file frame_track_and_type.hpp
 * @brief Wire track discriminators, disjoint message type namespaces, frame flags, and payload caps.
 *
 * Enforces Teleneko's dual-track architectural boundary at the framing layer:
 * - `Control` (`0x00`): authentication, device revocation, guest leases, heartbeats, errors.
 * - `TrackA`  (`0x01`): persistent, policy-governed, auditable chats (`c_<uuidv7>`).
 * - `TrackB`  (`0x02`): 1:1 online-only, device-bound, RAM-only secret sessions (`s_<uuidv7>`).
 *
 * @note Security invariant: Track B opcodes are strictly forbidden for guest principals (`g_*`)
 *       and never trigger disk or database writes on the server.
 * @note Thread-safety: Header-only `constexpr` definitions with no mutable state; thread-safe.
 */

#pragma once

#include <cstdint>

namespace teleneko::shared::protocol {

/**
 * @brief Strict track discriminator byte in the 16-byte BinaryFrameHeader.
 */
enum class FrameTrack : uint8_t {
  Control = 0x00, ///< Control plane: login, guest lease, device revocation, heartbeat, error.
  TrackA = 0x01,  ///< Persistent, policy-governed, auditable track (`c_<uuidv7>`).
  TrackB = 0x02,  ///< 1:1 online-only, device-bound, RAM-only secret track (`s_<uuidv7>`).
};

/**
 * @brief Disjoint 16-bit message type namespaces partitioned by FrameTrack.
 *
 * Security invariant: Each track owns a non-overlapping 256-opcode block so that any
 * cross-track confusion is rejected immediately during header decoding (`TrackViolation`).
 */
enum class FrameMsgType : uint16_t {
  // Control (0x0001..0x00FF)
  ControlError = 0x0001,               ///< Protocol or application error notification.
  ControlLoginRequest = 0x0002,        ///< Registered user authentication request.
  ControlLoginResponse = 0x0003,       ///< Authentication result / session grant.
  ControlGuestLeaseRequest = 0x0004,   ///< Unregistered guest Track A lease request.
  ControlGuestLeaseResponse = 0x0005,  ///< Issued guest lease token and expiry metadata.
  ControlDeviceRevoke = 0x0006,        ///< Explicit device revocation command/notification.
  ControlHeartbeat = 0x0007,           ///< Keepalive ping/pong frame.
  ControlLookupUserDevices = 0x0008,   ///< Lookup active device public keys for a registered user.
  ControlChangePassword = 0x0009,      ///< Authenticated registered user self-service password change.
  ControlRegisterRequest = 0x000A,     ///< Self-service user registration with an admin-issued invite token.
  ControlRegisterResponse = 0x000B,    ///< Registration + initial device login grant.
  ControlUpdateProfile = 0x000C,       ///< Update caller's public profile (display_name, avatar_sha256, bio).
  ControlGetProfile = 0x000D,          ///< Query a registered user's public profile by user_id or username.
  ControlPresenceUpdate = 0x000E,      ///< Update caller's RAM-only presence status (online/busy/away/invisible).
  ControlPresenceQuery = 0x000F,       ///< Query RAM-only presence status for a batch of registered users.
  ControlBlockUser = 0x0010,           ///< Block/unblock a registered user or list caller's blocked user IDs.
  ControlAck = 0x0011,                 ///< Generic empty success acknowledgement for operations without a typed response payload.
  ControlSearchUsers = 0x0012,         ///< Prefix/substring search over active registered users (capped at 20).
  ControlBeginTotpSetup = 0x0013,      ///< Step 1 of two-step TOTP enrollment/rotation (returns Base32 + otpauth URI).
  ControlConfirmTotpSetup = 0x0014,    ///< Step 2 of two-step TOTP enrollment/rotation (verifies code & commits atomically).
  ControlDisableTotp = 0x0015,         ///< Disable TOTP 2FA and zero all stored TOTP state & recovery codes.
  ControlRegenerateRecoveryCodes = 0x0016, ///< Regenerate single-use TOTP recovery codes (requires TOTP enabled).
  ControlBeginGpgBind = 0x0017,        ///< Step 1 of GPG key bind/rotate (issues one-time PoP challenge).
  ControlCommitGpgBind = 0x0018,       ///< Step 2 of GPG key bind/rotate (verifies PoP + key fingerprint).
  ControlRevokeGpgKey = 0x0019,        ///< Explicitly revoke a user's active or retired hosted GPG public key.
  ControlListUserGpgKeys = 0x001A,     ///< Fetch a registered user's hosted GPG key history (active/retired/revoked).
  ControlEndorseDevice = 0x001B,       ///< Cross-sign another active own device with an existing device Ed25519 key (KEY-2).
  ControlSyncHistoricalKeys = 0x001C,  ///< Same-account E2EE opaque relay of historical Track A K_epoch keys (KEY-3).

  // Track A (0x0100..0x01FF)
  TrackASendMessage = 0x0100,          ///< Submit an encrypted Track A message.
  TrackASendMessageAck = 0x0101,       ///< Server acknowledgement with assigned sequence/ID.
  TrackASyncRequest = 0x0102,          ///< Request incremental history sync from a cursor.
  TrackASyncResponse = 0x0103,         ///< Batch of persisted Track A messages/events.
  TrackARecallRequest = 0x0104,        ///< Request message recall (self or moderator).
  TrackARecallTombstone = 0x0105,      ///< Broadcast tombstone replacing a recalled message.
  TrackAEpochRotate = 0x0106,          ///< Chat epoch key rotation and wrapped DEK distribution.
  TrackAAnnouncementSet = 0x0107,      ///< Update chat announcement banner.
  TrackAPinToggle = 0x0108,            ///< Pin or unpin a Track A message.
  TrackAMediaUploadChunk = 0x0109,     ///< Upload encrypted CAS media blob chunk.
  TrackAMediaUploadAck = 0x010A,       ///< Acknowledge uploaded media chunk / SHA-256 digest.
  TrackAMediaDownloadRequest = 0x010B, ///< Request encrypted CAS media blob by SHA-256.
  TrackAMediaDownloadChunk = 0x010C,   ///< Streamed encrypted CAS media blob chunk.
  TrackACheckpointFetch = 0x010D,      ///< Fetch signed Merkle checkpoint for audit verification.
  TrackAMessagePush = 0x010E,          ///< Server-pushed live Track A SyncMessageItem to online members.
  TrackAListChats = 0x010F,            ///< List Track A chats joined by caller with unread/epoch metadata.
  TrackAListMembers = 0x0110,          ///< List active members and RBAC roles in a Track A chat.
  TrackACreateChat = 0x0111,           ///< Create a new Track A chat (`c_<uuidv7>`) online.
  TrackAInviteMember = 0x0112,         ///< Invite/add a principal to a Track A chat.
  TrackAKickMember = 0x0113,           ///< Kick a member, rotate epoch, and push TrackAEpochRotate.
  TrackAReadCursorUpdate = 0x0114,     ///< Monotonically advance caller's `last_read_seq` in a chat.
  TrackALeaveChat = 0x0115,            ///< Voluntary member departure from a Track A chat (rotates epoch).
  TrackASetMemberRole = 0x0116,        ///< Promote or demote a Track A chat member's RBAC role.
  TrackARenameChat = 0x0117,           ///< Rename a Track A group/channel/room title (Admin/Owner).
  TrackATransferOwnership = 0x0118,    ///< Atomically transfer Owner role to another active registered member.
  TrackAMuteMember = 0x0119,           ///< Temporarily mute or unmute a lower-privileged member in a Track A chat.
  TrackAToggleReaction = 0x011A,       ///< Add or remove an emoji reaction on an active Track A message.
  TrackAReactionPush = 0x011B,         ///< Server-pushed live emoji reaction update to online chat members.
  TrackATypingIndicator = 0x011C,      ///< RAM-only live typing indicator (client -> server -> online chat members).
  TrackASetChatMute = 0x011D,          ///< Update caller's own per-chat notification mute preference.
  TrackASetSlowMode = 0x011E,          ///< Configure per-chat slow mode max messages per minute (Admin/Owner).
  TrackAUpdateChatPolicy = 0x011F,     ///< Atomically update unified L2 per-chat policies under L1 ceilings.
  TrackAListPublicChats = 0x0120,      ///< Discover discoverable `public_channel` Track A chats.
  TrackAJoinPublicChat = 0x0121,       ///< Self-service join into a `public_channel` Track A chat.
  TrackADistributeEpochKeys = 0x0122,  ///< Upload client-sealed opaque epoch key bundles (e.g. multi-device sync).
  TrackAArchiveChat = 0x0123,          ///< Soft-archive or unarchive a Track A chat (Owner-only; never hard-deletes).

  // Track B (0x0200..0x02FF)
  TrackBSessionOffer = 0x0200,         ///< Initiate 1:1 online Track B ephemeral session.
  TrackBSessionAccept = 0x0201,        ///< Accept Track B session offer with peer handshake data.
  TrackBRatchetMessage = 0x0202,       ///< Ephemeral E2EE ratcheted message frame (RAM-only).
  TrackBEphemeralMediaChunk = 0x0203,  ///< Ephemeral RAM-only media chunk (never persisted).
  TrackBBurnAck = 0x0204,              ///< Explicit read-and-burn acknowledgement.
  TrackBShutdownWipe = 0x0205,         ///< Immediate session teardown and memory-wipe signal.
};

/**
 * @brief Bitmask flags carried in bytes 8..9 of BinaryFrameHeader.
 *
 * @note Payload compression is intentionally omitted for encrypted frames to prevent
 *       compression side-channel oracles (CRIME/BREACH).
 */
enum class FrameFlags : uint16_t {
  None = 0x0000,         ///< No flags set.
  RequiresAck = 0x0001,  ///< Sender expects an explicit acknowledgement frame.
  IsFragment = 0x0002,   ///< Payload is part of a multi-frame fragmented transfer.
  EndOfStream = 0x0004,  ///< Final frame in a fragmented transfer or logical stream.
  ShutdownWipe = 0x0008, ///< Signals immediate zeroization/teardown of ephemeral state.
};

/**
 * @brief Validates that @p msg_type belongs strictly to the declared @p track namespace.
 * @param track Declared FrameTrack from the frame header.
 * @param msg_type Declared FrameMsgType from the frame header.
 * @return `true` if @p msg_type falls within @p track's reserved opcode range, `false` otherwise.
 */
constexpr bool is_msg_type_valid_for_track(FrameTrack track, FrameMsgType msg_type) noexcept {
  const uint16_t raw = static_cast<uint16_t>(msg_type);
  switch (track) {
    case FrameTrack::Control:
      return raw >= 0x0001 && raw <= 0x00FF;
    case FrameTrack::TrackA:
      return raw >= 0x0100 && raw <= 0x01FF;
    case FrameTrack::TrackB:
      return raw >= 0x0200 && raw <= 0x02FF;
  }
  return false;
}

/**
 * @brief Returns the maximum permitted payload size (in bytes) for a track/opcode pair.
 *
 * Enforced by BinaryFrameHeader::decode() before the receiver allocates payload memory
 * to defend against memory-exhaustion DoS attacks.
 *
 * @param track Validated FrameTrack.
 * @param msg_type Validated FrameMsgType.
 * @return Maximum payload size in bytes (`256 KiB` Control, `4 MiB` Track A default,
 *         `8 MiB` Track A media chunks, `1 MiB` Track B strict RAM-only cap).
 */
constexpr uint32_t max_payload_bytes_for_track(FrameTrack track, FrameMsgType msg_type) noexcept {
  switch (track) {
    case FrameTrack::Control:
      return 256U * 1024U;  // 256 KiB
    case FrameTrack::TrackA:
      if (msg_type == FrameMsgType::TrackAMediaUploadChunk ||
          msg_type == FrameMsgType::TrackAMediaDownloadChunk) {
        return 8U * 1024U * 1024U;  // 8 MiB CAS media chunk
      }
      return 4U * 1024U * 1024U;  // 4 MiB Track A frame
    case FrameTrack::TrackB:
      return 1U * 1024U * 1024U;  // 1 MiB strict RAM-only cap
  }
  return 0U;
}

}  // namespace teleneko::shared::protocol

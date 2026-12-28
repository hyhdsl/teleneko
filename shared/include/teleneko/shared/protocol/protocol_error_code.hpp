#pragma once

#include <cstdint>
#include <string_view>

namespace teleneko::shared::protocol {

// Canonical wire & API error codes shared across server-core, server-cli, and client-core.
enum class ProtocolErrorCode : uint32_t {
  Ok = 0,
  BadFrameHeader = 1001,
  UnsupportedVersion = 1002,
  TrackViolation = 1003,         // Cross-track routing or type mismatch (fatal disconnect)
  PayloadTooLarge = 1004,
  InvalidIdentifier = 1005,
  InvalidSignature = 1006,
  AuthenticationFailed = 2001,
  TotpRequired = 2002,
  TotpInvalid = 2003,
  DeviceRevoked = 2004,
  GuestDisabled = 2005,
  GuestLeaseExpired = 2006,
  Forbidden = 403,               // RBAC denied or Review API queried with s_<uuidv7>
  NotFound = 404,
  RetentionExpiredGone = 410,    // Cursor or media older than effective_cutoff_ms (HTTP 410 Gone)
  TrackBPeerOffline = 5001,      // Track B peer not online; never queued
  TrackBBackpressureFull = 5002, // Track B bounded RAM queue full; frame dropped/rejected
  TrackBGuestForbidden = 5003,   // Guests cannot participate in Track B
  InternalError = 500,
};

constexpr std::string_view error_code_name(ProtocolErrorCode code) noexcept {
  switch (code) {
    case ProtocolErrorCode::Ok: return "OK";
    case ProtocolErrorCode::BadFrameHeader: return "BAD_FRAME_HEADER";
    case ProtocolErrorCode::UnsupportedVersion: return "UNSUPPORTED_VERSION";
    case ProtocolErrorCode::TrackViolation: return "TRACK_VIOLATION";
    case ProtocolErrorCode::PayloadTooLarge: return "PAYLOAD_TOO_LARGE";
    case ProtocolErrorCode::InvalidIdentifier: return "INVALID_IDENTIFIER";
    case ProtocolErrorCode::InvalidSignature: return "INVALID_SIGNATURE";
    case ProtocolErrorCode::AuthenticationFailed: return "AUTHENTICATION_FAILED";
    case ProtocolErrorCode::TotpRequired: return "TOTP_REQUIRED";
    case ProtocolErrorCode::TotpInvalid: return "TOTP_INVALID";
    case ProtocolErrorCode::DeviceRevoked: return "DEVICE_REVOKED";
    case ProtocolErrorCode::GuestDisabled: return "GUEST_DISABLED";
    case ProtocolErrorCode::GuestLeaseExpired: return "GUEST_LEASE_EXPIRED";
    case ProtocolErrorCode::Forbidden: return "FORBIDDEN";
    case ProtocolErrorCode::NotFound: return "NOT_FOUND";
    case ProtocolErrorCode::RetentionExpiredGone: return "RETENTION_EXPIRED_GONE";
    case ProtocolErrorCode::TrackBPeerOffline: return "TRACK_B_PEER_OFFLINE";
    case ProtocolErrorCode::TrackBBackpressureFull: return "TRACK_B_BACKPRESSURE_FULL";
    case ProtocolErrorCode::TrackBGuestForbidden: return "TRACK_B_GUEST_FORBIDDEN";
    case ProtocolErrorCode::InternalError: return "INTERNAL_ERROR";
  }
  return "UNKNOWN";
}

}  // namespace teleneko::shared::protocol

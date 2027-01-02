/**
 * @file protocol_error_code.hpp
 * @brief Canonical wire and API error codes shared across server-core, server-cli, and client-core.
 *
 * Numeric ranges group errors by subsystem:
 * - `0`              : Success (`Ok`)
 * - `403/404/410/429/500`: HTTP-aligned authorization, resource, retention, rate-limit, and internal codes
 * - `1001..1006`     : Framing, version, cross-track, identifier, and signature validation errors
 * - `2001..2006`     : Authentication, TOTP 2FA, device revocation, and guest lease errors
 * - `5001..5003`     : Track B online-only routing, backpressure, and guest-isolation errors
 *
 * @note Thread-safety: Header-only `constexpr` enum and lookup helper; inherently thread-safe.
 */

#pragma once

#include <cstdint>
#include <string_view>

namespace teleneko::shared::protocol {

/**
 * @brief Canonical wire & API error codes shared across all Teleneko binaries.
 */
enum class ProtocolErrorCode : uint32_t {
  Ok = 0,                        ///< Operation succeeded.
  BadFrameHeader = 1001,         ///< Invalid magic bytes or non-zero reserved header field.
  UnsupportedVersion = 1002,     ///< Wire protocol version is not supported.
  TrackViolation = 1003,         ///< Cross-track routing or opcode mismatch (fatal disconnect).
  PayloadTooLarge = 1004,        ///< Declared payload exceeds per-track/per-opcode byte cap.
  InvalidIdentifier = 1005,      ///< Malformed or wrong-prefix RFC 9562 PrefixedUuidV7.
  InvalidSignature = 1006,       ///< Ed25519 signature or AEAD authentication tag verification failed.
  AuthenticationFailed = 2001,   ///< Invalid credentials or unauthenticated session.
  TotpRequired = 2002,           ///< Account requires a 6-digit RFC 6238 TOTP code to complete login.
  TotpInvalid = 2003,            ///< Supplied TOTP code failed verification or was replayed.
  DeviceRevoked = 2004,          ///< Client device (`d_*`) has been revoked.
  GuestDisabled = 2005,          ///< Server policy currently disables Track A guest access.
  GuestLeaseExpired = 2006,      ///< Guest lease token (`g_*`) has expired.
  Forbidden = 403,               ///< RBAC permission denied or audit API queried with Track B `s_*`.
  NotFound = 404,                ///< Requested chat, message, media blob, or checkpoint does not exist.
  RetentionExpiredGone = 410,    ///< Cursor or media older than `effective_cutoff_ms` (HTTP 410 Gone).
  RateLimited = 429,             ///< Too many failed authentication or control requests (HTTP 429).
  TrackBPeerOffline = 5001,      ///< Track B peer is offline; Track B frames are never queued to disk.
  TrackBBackpressureFull = 5002, ///< Track B bounded RAM queue is full; frame dropped/rejected.
  TrackBGuestForbidden = 5003,   ///< Guest principals (`g_*`) are strictly forbidden on Track B.
  InternalError = 500,           ///< Unclassified internal server or cryptographic error.
};

/**
 * @brief Returns the canonical uppercase symbolic name for a ProtocolErrorCode.
 * @param code Error code enumerator.
 * @return Static ASCII string view suitable for JSON logs, CLI output, and diagnostics.
 */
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
    case ProtocolErrorCode::RateLimited: return "RATE_LIMITED";
    case ProtocolErrorCode::TrackBPeerOffline: return "TRACK_B_PEER_OFFLINE";
    case ProtocolErrorCode::TrackBBackpressureFull: return "TRACK_B_BACKPRESSURE_FULL";
    case ProtocolErrorCode::TrackBGuestForbidden: return "TRACK_B_GUEST_FORBIDDEN";
    case ProtocolErrorCode::InternalError: return "INTERNAL_ERROR";
  }
  return "UNKNOWN";
}

}  // namespace teleneko::shared::protocol

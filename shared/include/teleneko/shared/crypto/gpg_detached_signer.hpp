/**
 * @file gpg_detached_signer.hpp
 * @brief Cross-platform isolated OpenPGP/GPG detached signing, verification, and public key inspection.
 *
 * Security invariants:
 * - Zero shell interpolation (POSIX `fork`/`execvp` or Windows `CreateProcessA` with absolute path).
 * - Verification and key inspection always run inside an ephemeral `0700` `GNUPGHOME`.
 * - Strictly parses GnuPG `--status-fd` lines, explicitly rejecting `REVKEYSIG` and
 *   distinguishing `EXPKEYSIG`/`EXPSIG` between `Live` and `Historical` verification modes.
 * - Enforces hard subprocess timeouts (POSIX `poll` + `waitpid(WNOHANG)` + `SIGKILL`;
 *   Windows `WaitForSingleObject` + `TerminateProcess`).
 */

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/shared/protocol/message_content_codec.hpp"

namespace teleneko::shared::crypto {

/**
 * @brief Verification mode controlling how expired (non-revoked) keys/signatures are handled.
 */
enum class GpgVerifyMode : uint8_t {
  Live = 0,        ///< Rejects both revoked and expired keys/signatures.
  Historical = 1,  ///< Rejects revoked keys; accepts valid signatures from expired/retired historical keys.
};

/**
 * @brief Granular outcome classification for OpenPGP/GPG signature verification.
 */
enum class GpgVerifyStatus : uint8_t {
  Invalid = 0,                ///< Signature invalid, malformed, or fingerprint mismatch.
  Valid = 1,                  ///< Valid live signature from active non-expired, non-revoked key.
  ValidExpiredHistorical = 2, ///< Valid historical signature from retired/expired (non-revoked) key.
  RevokedKeyRejected = 3,     ///< Rejected because key is marked revoked (`REVKEYSIG` or DB `revoked`).
  ExpiredKeyRejected = 4,     ///< Rejected in `Live` mode due to `EXPKEYSIG` or `EXPSIG`.
  GpgUnavailable = 5,         ///< No usable `gpg` binary found on host.
  Timeout = 6,                ///< Subprocess exceeded timeout and was forcefully terminated.
};

/**
 * @brief Result of verifying a detached OpenPGP/GPG signature against a hosted public key.
 */
struct GpgVerifyResult {
  bool valid = false;                ///< True iff signature verified under the requested mode.
  bool gpg_available = true;         ///< False when no `gpg` binary is installed on this host.
  bool tofu_changed_warning = false; ///< True when peer hosted GPG fingerprint changed without valid handover (`GPG-4`).
  GpgVerifyStatus status = GpgVerifyStatus::Invalid; ///< Detailed verification outcome enum.
  std::string matched_fingerprint;   ///< Uppercase fingerprint matched from `VALIDSIG` (when valid).
  std::string diagnostic;            ///< Human-readable status or error diagnostic.
};

/**
 * @brief Result of producing a detached ASCII-armored OpenPGP/GPG signature.
 */
struct GpgSignResult {
  bool ok = false;                   ///< True iff `gpg --detach-sign --armor` succeeded.
  bool gpg_available = true;         ///< False when no `gpg` binary is installed on this host.
  std::string armored_signature;     ///< Produced ASCII-armored `-----BEGIN PGP SIGNATURE-----` block.
  std::string diagnostic;            ///< Human-readable status or error diagnostic.
};

/**
 * @brief Result of parsing and validating an ASCII-armored OpenPGP public key block.
 */
struct GpgPublicKeyInspection {
  bool ok = false;                   ///< True iff exactly one non-revoked, non-expired primary key was parsed.
  bool gpg_available = true;         ///< False when no `gpg` binary is installed on this host.
  size_t primary_key_count = 0;      ///< Number of primary `pub:` records present in the armored block.
  std::string primary_fingerprint;   ///< Uppercase 40-hex (v4) or 64-hex (v5/v6) primary fingerprint.
  bool is_revoked = false;           ///< True if the primary key carries revoked validity `'r'`.
  bool is_expired = false;           ///< True if the primary key carries expired validity `'e'`.
  std::string diagnostic;            ///< Human-readable diagnostic message.
};

/**
 * @brief Result of running a timeout-bounded subprocess (also exposed for deterministic timeout tests).
 */
struct GpgSubprocessResult {
  bool launched = false;
  bool timed_out = false;
  int exit_code = -1;
  std::string stdout_text;
};

/**
 * @brief Stateless isolated `gpg` CLI wrapper for detached signing, verification, and key inspection.
 */
class GpgDetachedSigner {
 public:
  static constexpr uint32_t kDefaultTimeoutMs = 15'000U;

  /**
   * @brief Probes whether a working `gpg` executable is available.
   * @return `true` if `gpg --version` exits with status `0`.
   */
  static bool is_gpg_available();

  /**
   * @brief Resolves a safe absolute executable path for `gpg` (never searches CWD on Windows).
   */
  static std::optional<std::string> resolve_safe_gpg_executable();

  /**
   * @brief Executes @p executable directly (no shell) with a hard wall-clock timeout in ms.
   */
  static GpgSubprocessResult run_executable_with_timeout(
      std::string_view executable,
      const std::vector<std::string>& args,
      std::optional<std::string_view> stdin_payload = std::nullopt,
      uint32_t timeout_ms = kDefaultTimeoutMs);

  /**
   * @brief Inspects an ASCII-armored PGP public key block in an isolated `0700` `GNUPGHOME`.
   *
   * Rejects blocks containing 0 or >1 primary keys, revoked keys, or expired keys, and
   * returns the canonical uppercase primary key fingerprint.
   */
  static GpgPublicKeyInspection inspect_public_key_armored(
      std::string_view armored_public_key,
      uint32_t timeout_ms = kDefaultTimeoutMs);

  /**
   * @brief Pure parser for `gpg --with-colons --fingerprint --list-keys` output.
   */
  static GpgPublicKeyInspection parse_colon_public_key_listing(std::string_view listing_output);

  /**
   * @brief Produces a detached ASCII-armored GPG signature over @p payload.
   */
  static GpgSignResult sign_detached(std::string_view payload,
                                     std::string_view key_fingerprint,
                                     std::string_view custom_gnupghome = {},
                                     uint32_t timeout_ms = kDefaultTimeoutMs);

  /**
   * @brief Verifies a detached ASCII-armored GPG signature inside an ephemeral isolated keyring.
   */
  static GpgVerifyResult verify_detached(std::string_view payload,
                                         std::string_view armored_signature,
                                         std::string_view expected_public_key_armored,
                                         std::string_view expected_fingerprint,
                                         GpgVerifyMode mode = GpgVerifyMode::Live,
                                         uint32_t timeout_ms = kDefaultTimeoutMs);

  /**
   * @brief Verifies a detached signature against a hosted key record carrying lifecycle status
   *        (`"active"`, `"retired"`, or `"revoked"`).
   */
  static GpgVerifyResult verify_with_hosted_key_status(
      std::string_view payload,
      std::string_view armored_signature,
      std::string_view hosted_public_key_armored,
      std::string_view hosted_fingerprint,
      std::string_view key_status,
      uint32_t timeout_ms = kDefaultTimeoutMs);

  /**
   * @brief Legacy v1 wrapper signing @p content via `canonical_gpg_signable_text(content)`.
   */
  static GpgSignResult sign_message_content(
      protocol::StructuredMessageContent& content,
      std::string_view key_fingerprint,
      std::string_view custom_gnupghome = {});

  /**
   * @brief Legacy v1 wrapper verifying `content.gpg_signature` against a peer's hosted GPG key.
   */
  static GpgVerifyResult verify_message_content(
      const protocol::StructuredMessageContent& content,
      std::string_view expected_public_key_armored,
      std::string_view expected_fingerprint,
      GpgVerifyMode mode = GpgVerifyMode::Live);

  /**
   * @brief Context-bound v2 wrapper signing @p content via `canonical_gpg_signable_text_v2()`.
   */
  static GpgSignResult sign_message_content_v2(
      protocol::StructuredMessageContent& content,
      const protocol::GpgSignContext& ctx,
      std::string_view key_fingerprint,
      std::string_view custom_gnupghome = {});

  /**
   * @brief Context-bound v2 wrapper verifying `content.gpg_signature` against a hosted GPG key
   *        and lifecycle status (`"active"`, `"retired"`, `"revoked"`).
   */
  static GpgVerifyResult verify_message_content_v2(
      const protocol::StructuredMessageContent& content,
      const protocol::GpgSignContext& ctx,
      std::string_view expected_public_key_armored,
      std::string_view expected_fingerprint,
      std::string_view key_status = "active");

  /**
   * @brief Pure parser for GnuPG `--status-fd` output with strict REVKEYSIG/EXPKEYSIG/EXPSIG rules.
   */
  static GpgVerifyResult parse_status_output(std::string_view status_fd_output,
                                             std::string_view expected_fingerprint,
                                             GpgVerifyMode mode = GpgVerifyMode::Live);

  /**
   * @brief Convenience boolean wrapper over `parse_status_output(..., GpgVerifyMode::Live)`.
   */
  static bool parse_validsig_status_output(std::string_view status_fd_output,
                                           std::string_view expected_fingerprint,
                                           std::string* matched_fpr_out = nullptr);

  /**
   * @brief Builds the canonical UTF-8 handover statement signed by a user's old GPG private key
   *        when authorizing rotation to @p new_fingerprint (`GPG-4`).
   */
  static std::string canonical_gpg_handover_text(std::string_view user_id,
                                                 std::string_view old_fingerprint,
                                                 std::string_view new_fingerprint);

  /**
   * @brief Verifies an optional old-GPG-key handover signature authorizing rotation from
   *        @p old_fingerprint to @p new_fingerprint (`GPG-4`).
   */
  static GpgVerifyResult verify_gpg_key_handover(std::string_view user_id,
                                                 std::string_view old_fingerprint,
                                                 std::string_view old_public_key_armored,
                                                 std::string_view new_fingerprint,
                                                 std::string_view handover_armored_signature,
                                                 uint32_t timeout_ms = kDefaultTimeoutMs);
};

}  // namespace teleneko::shared::crypto

/**
 * @file gpg_detached_signer.hpp
 * @brief Zero-dependency isolated OpenPGP/GPG detached signing and verification helper for client-core.
 *
 * Invokes the system `gpg` executable directly (POSIX `fork`/`execvp` or Windows `CreateProcessA`,
 * never via a shell) so clients can attach optional personal GPG authorship signatures to
 * important Track A messages and group announcements, and verify peers' signatures against
 * server-hosted armored GPG public keys inside an ephemeral isolated `GNUPGHOME`.
 *
 * Security invariants:
 * - Zero shell interpolation (immune to command injection).
 * - Verification always runs inside a fresh `0700` temporary `GNUPGHOME` containing ONLY
 *   the peer's hosted public key, never polluting the user's real `~/.gnupg` keyring.
 * - Strictly parses GnuPG `--status-fd` `VALIDSIG` lines and verifies fingerprint match
 *   (supporting both primary key and signing subkey fingerprints, e.g. YubiKey).
 */

#pragma once

#include <optional>
#include <string>
#include <string_view>

#include "teleneko/shared/protocol/message_content_codec.hpp"

namespace teleneko::client::crypto {

/**
 * @brief Result of verifying a detached OpenPGP/GPG signature against a hosted public key.
 */
struct GpgVerifyResult {
  bool valid = false;                ///< True iff `gpg` reported `VALIDSIG` matching `expected_fingerprint`.
  bool gpg_available = true;         ///< False when no `gpg` binary is installed on this host.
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
 * @brief Stateless isolated `gpg` CLI wrapper for detached signing and verification.
 */
class GpgDetachedSigner {
 public:
  /**
   * @brief Probes whether a working `gpg` executable is available on `PATH`.
   * @return `true` if `gpg --version` exits with status `0`.
   */
  static bool is_gpg_available();

  /**
   * @brief Produces a detached ASCII-armored GPG signature over @p payload.
   *
   * Uses the user's default `~/.gnupg` (supporting hardware tokens / YubiKey / pinentry)
   * unless @p custom_gnupghome is non-empty.
   *
   * @param payload          Exact UTF-8/binary bytes to sign.
   * @param key_fingerprint  Signing key fingerprint or key ID (`--local-user`).
   * @param custom_gnupghome Optional isolated `GNUPGHOME` directory override (mainly for tests/profiles).
   * @return `GpgSignResult` containing the detached armored signature on success.
   */
  static GpgSignResult sign_detached(std::string_view payload,
                                     std::string_view key_fingerprint,
                                     std::string_view custom_gnupghome = {});

  /**
   * @brief Verifies a detached ASCII-armored GPG signature inside an ephemeral isolated keyring.
   *
   * Creates a fresh `0700` temporary `GNUPGHOME`, imports ONLY @p expected_public_key_armored,
   * runs `gpg --batch --status-fd 1 --verify`, and checks `VALIDSIG` against @p expected_fingerprint.
   *
   * @param payload                    Exact bytes that were signed.
   * @param armored_signature          Detached ASCII-armored PGP signature block.
   * @param expected_public_key_armored Sender's server-hosted ASCII-armored PGP public key block.
   * @param expected_fingerprint       Expected 40-hex (v4) or 64-hex (v5/v6) OpenPGP fingerprint.
   * @return `GpgVerifyResult` detailing verification outcome.
   */
  static GpgVerifyResult verify_detached(std::string_view payload,
                                         std::string_view armored_signature,
                                         std::string_view expected_public_key_armored,
                                         std::string_view expected_fingerprint);

  /**
   * @brief Convenience wrapper signing @p content via `MessageContentCodec::canonical_gpg_signable_text()`.
   *
   * On success, populates `content.gpg_signature` with the normalized fingerprint and armored signature.
   */
  static GpgSignResult sign_message_content(
      shared::protocol::StructuredMessageContent& content,
      std::string_view key_fingerprint,
      std::string_view custom_gnupghome = {});

  /**
   * @brief Convenience wrapper verifying `content.gpg_signature` against a peer's hosted GPG public key.
   */
  static GpgVerifyResult verify_message_content(
      const shared::protocol::StructuredMessageContent& content,
      std::string_view expected_public_key_armored,
      std::string_view expected_fingerprint);

  /**
   * @brief Pure parser for GnuPG `--status-fd` output checking for a matching `VALIDSIG` line.
   *
   * Matches @p expected_fingerprint case-insensitively against either the signing key
   * fingerprint (field 0) or the optional primary key fingerprint (field 9, supporting
   * hardware signing subkeys).
   *
   * @param status_fd_output     Raw text captured from `gpg --status-fd 1`.
   * @param expected_fingerprint Expected 40-hex or 64-hex OpenPGP fingerprint.
   * @param matched_fpr_out      Optional output receiving the uppercase matched fingerprint.
   * @return `true` if a valid signature matching @p expected_fingerprint is present.
   */
  static bool parse_validsig_status_output(std::string_view status_fd_output,
                                           std::string_view expected_fingerprint,
                                           std::string* matched_fpr_out = nullptr);
};

}  // namespace teleneko::client::crypto

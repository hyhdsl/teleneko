/**
 * @file gpg_detached_signer.hpp
 * @brief Client-core forwarding header exposing `teleneko::shared::crypto::GpgDetachedSigner`
 *        and its verification/signing types inside `teleneko::client::crypto`.
 *
 * Architectural role:
 * - Provides a stable client-namespace facade over the shared GPG detached-signature
 *   subprocess wrapper (used by `ClientAppEngine` for optional Track A message
 *   auto-signing and TOFU/strict peer verification).
 *
 * Thread safety & zeroization:
 * - Inherited from `teleneko::shared::crypto::GpgDetachedSigner`: each signing or
 *   verification call spawns an isolated `gpg` child process with explicit argv
 *   (no shell interpolation) and never caches private GPG passphrases in client RAM.
 */

#pragma once

#include "teleneko/shared/crypto/gpg_detached_signer.hpp"

namespace teleneko::client::crypto {

/// Verification policy (`Off`, `Tofu`, `Strict`) for inbound GPG detached signatures.
using GpgVerifyMode = shared::crypto::GpgVerifyMode;
/// Outcome classification of a detached GPG signature check.
using GpgVerifyStatus = shared::crypto::GpgVerifyStatus;
/// Detailed verification result including signer fingerprint and diagnostic status.
using GpgVerifyResult = shared::crypto::GpgVerifyResult;
/// Output of signing a canonical payload (ASCII-armored detached signature + metadata).
using GpgSignResult = shared::crypto::GpgSignResult;
/// Parsed metadata extracted from an armored public key block (fingerprint, UIDs, validity).
using GpgPublicKeyInspection = shared::crypto::GpgPublicKeyInspection;
/// Low-level exit code and captured stdout/stderr from a `gpg` subprocess invocation.
using GpgSubprocessResult = shared::crypto::GpgSubprocessResult;
/// Stateless facade wrapping external `gpg` signing, verification, and key inspection.
using GpgDetachedSigner = shared::crypto::GpgDetachedSigner;

}  // namespace teleneko::client::crypto

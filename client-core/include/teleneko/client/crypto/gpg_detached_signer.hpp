/**
 * @file gpg_detached_signer.hpp
 * @brief Client-core forwarding header exposing `teleneko::shared::crypto::GpgDetachedSigner`.
 */

#pragma once

#include "teleneko/shared/crypto/gpg_detached_signer.hpp"

namespace teleneko::client::crypto {

using GpgVerifyMode = shared::crypto::GpgVerifyMode;
using GpgVerifyStatus = shared::crypto::GpgVerifyStatus;
using GpgVerifyResult = shared::crypto::GpgVerifyResult;
using GpgSignResult = shared::crypto::GpgSignResult;
using GpgPublicKeyInspection = shared::crypto::GpgPublicKeyInspection;
using GpgSubprocessResult = shared::crypto::GpgSubprocessResult;
using GpgDetachedSigner = shared::crypto::GpgDetachedSigner;

}  // namespace teleneko::client::crypto

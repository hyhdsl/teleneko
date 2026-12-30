/**
 * @file epoch_key_distributor.cpp
 * @brief Implementation of per-device Track A epoch key sealing and binary bundle codec.
 */

#include "teleneko/shared/crypto/epoch_key_distributor.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include "teleneko/shared/crypto/aead_cipher.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::shared::crypto {

namespace {

/**
 * @brief Constructs canonical AAD binding `(chat_id, epoch, device_id)` to prevent key transplantation.
 */
std::vector<uint8_t> build_epoch_wrap_aad(std::string_view chat_id,
                                          uint64_t epoch,
                                          std::string_view device_id) {
  protocol::CanonicalSerializer ser("teleneko.v2.epoch_wrap.aad");
  ser.write_string(chat_id);
  ser.write_u64(epoch);
  ser.write_string(device_id);
  return ser.bytes();
}

/**
 * @brief Builds a contributory 64-byte HKDF salt `eph_pub(32) || device_x25519_pub(32)`
 *        binding both Diffie-Hellman public keys to defend against UKS attacks.
 */
std::array<uint8_t, 64> build_epoch_wrap_salt(std::span<const uint8_t> eph_pub,
                                              std::span<const uint8_t> device_pub) {
  std::array<uint8_t, 64> salt{};
  std::copy(eph_pub.begin(), eph_pub.end(), salt.begin());
  std::copy(device_pub.begin(), device_pub.end(), salt.begin() + 32);
  return salt;
}

void append_u32_be(std::vector<uint8_t>& out, uint32_t v) {
  out.push_back(static_cast<uint8_t>((v >> 24U) & 0xFFU));
  out.push_back(static_cast<uint8_t>((v >> 16U) & 0xFFU));
  out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
  out.push_back(static_cast<uint8_t>(v & 0xFFU));
}

void append_u16_be(std::vector<uint8_t>& out, uint16_t v) {
  out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
  out.push_back(static_cast<uint8_t>(v & 0xFFU));
}

bool read_u32_be(std::span<const uint8_t> in, size_t& pos, uint32_t& out) {
  if (pos + 4 > in.size()) {
    return false;
  }
  out = (static_cast<uint32_t>(in[pos]) << 24U) |
        (static_cast<uint32_t>(in[pos + 1]) << 16U) |
        (static_cast<uint32_t>(in[pos + 2]) << 8U) |
        static_cast<uint32_t>(in[pos + 3]);
  pos += 4;
  return true;
}

bool read_u16_be(std::span<const uint8_t> in, size_t& pos, uint16_t& out) {
  if (pos + 2 > in.size()) {
    return false;
  }
  out = static_cast<uint16_t>((static_cast<uint16_t>(in[pos]) << 8U) |
                              static_cast<uint16_t>(in[pos + 1]));
  pos += 2;
  return true;
}

}  // namespace

std::optional<std::vector<uint8_t>> EpochKeyDistributor::seal_for_device(
    std::string_view chat_id,
    uint64_t epoch,
    std::string_view device_id,
    std::span<const uint8_t> epoch_key,
    std::span<const uint8_t> device_x25519_pub) {
  if (epoch_key.size() != kEpochKeyBytes || device_x25519_pub.size() != X25519KeyPair::kKeyBytes) {
    return std::nullopt;
  }

  const auto eph = X25519KeyPair::generate();
  const auto shared = x25519_shared_secret(eph.secret_key, device_x25519_pub);
  if (!shared.has_value()) {
    return std::nullopt;
  }

  const auto aad = build_epoch_wrap_aad(chat_id, epoch, device_id);
  const auto salt = build_epoch_wrap_salt(eph.public_key, device_x25519_pub);
  const auto wrap_key = hkdf_sha256(shared->span(), salt, aad, XChaCha20Poly1305Cipher::kKeyBytes);
  if (!wrap_key.has_value()) {
    return std::nullopt;
  }

  const auto nonce = XChaCha20Poly1305Cipher::generate_nonce();
  const auto ct = XChaCha20Poly1305Cipher::encrypt(wrap_key->span(), nonce, epoch_key, aad);
  if (!ct.has_value() || ct->size() != kEpochKeyBytes + XChaCha20Poly1305Cipher::kTagBytes) {
    return std::nullopt;
  }

  // Pack fixed 104-byte wire blob: eph_pub(32) || nonce(24) || ct(32) || tag(16).
  std::vector<uint8_t> blob;
  blob.reserve(kSealedBlobBytes);
  blob.insert(blob.end(), eph.public_key.begin(), eph.public_key.end());
  blob.insert(blob.end(), nonce.begin(), nonce.end());
  blob.insert(blob.end(), ct->begin(), ct->end());
  return blob;
}

std::optional<SecureByteBuffer> EpochKeyDistributor::open_for_device(
    std::string_view chat_id,
    uint64_t epoch,
    std::string_view device_id,
    std::span<const uint8_t> sealed_blob,
    const SecureByteBuffer& device_x25519_secret) {
  if (sealed_blob.size() != kSealedBlobBytes ||
      device_x25519_secret.size() != X25519KeyPair::kKeyBytes) {
    return std::nullopt;
  }

  const auto eph_pub = sealed_blob.subspan(0, X25519KeyPair::kKeyBytes);
  const auto nonce = sealed_blob.subspan(
      X25519KeyPair::kKeyBytes, XChaCha20Poly1305Cipher::kNonceBytes);
  const auto ct = sealed_blob.subspan(
      X25519KeyPair::kKeyBytes + XChaCha20Poly1305Cipher::kNonceBytes);

  const auto own_kp = X25519KeyPair::from_secret_key(device_x25519_secret.span());
  if (!own_kp.has_value()) {
    return std::nullopt;
  }
  const auto shared = x25519_shared_secret(device_x25519_secret, eph_pub);
  if (!shared.has_value()) {
    return std::nullopt;
  }

  const auto aad = build_epoch_wrap_aad(chat_id, epoch, device_id);
  const auto salt = build_epoch_wrap_salt(eph_pub, own_kp->public_key);
  const auto wrap_key = hkdf_sha256(shared->span(), salt, aad, XChaCha20Poly1305Cipher::kKeyBytes);
  if (!wrap_key.has_value()) {
    return std::nullopt;
  }

  auto pt = XChaCha20Poly1305Cipher::decrypt(wrap_key->span(), nonce, ct, aad);
  if (!pt.has_value() || pt->size() != kEpochKeyBytes) {
    return std::nullopt;
  }
  return pt;
}

std::vector<uint8_t> EpochKeyDistributor::encode_device_key_bundle(
    const std::vector<DeviceWrappedEpochKey>& entries) {
  std::vector<uint8_t> out;
  append_u32_be(out, static_cast<uint32_t>(entries.size()));
  for (const auto& entry : entries) {
    const uint16_t id_len = static_cast<uint16_t>(
        std::min<size_t>(entry.device_id.size(), 65535U));
    const uint16_t blob_len = static_cast<uint16_t>(
        std::min<size_t>(entry.sealed_blob.size(), 65535U));
    append_u16_be(out, id_len);
    out.insert(out.end(), entry.device_id.begin(), entry.device_id.begin() + id_len);
    append_u16_be(out, blob_len);
    out.insert(out.end(), entry.sealed_blob.begin(), entry.sealed_blob.begin() + blob_len);
  }
  return out;
}

std::optional<std::vector<DeviceWrappedEpochKey>> EpochKeyDistributor::decode_device_key_bundle(
    std::span<const uint8_t> encoded) {
  if (encoded.empty()) {
    return std::vector<DeviceWrappedEpochKey>{};
  }
  size_t pos = 0;
  uint32_t count = 0;
  // Cap decoded bundle count at 1024 devices to bound memory allocation on untrusted input.
  if (!read_u32_be(encoded, pos, count) || count > 1024U) {
    return std::nullopt;
  }
  std::vector<DeviceWrappedEpochKey> result;
  result.reserve(count);
  for (uint32_t i = 0; i < count; ++i) {
    uint16_t id_len = 0;
    if (!read_u16_be(encoded, pos, id_len) || pos + id_len > encoded.size()) {
      return std::nullopt;
    }
    std::string dev_id(reinterpret_cast<const char*>(encoded.data() + pos), id_len);
    pos += id_len;

    uint16_t blob_len = 0;
    if (!read_u16_be(encoded, pos, blob_len) || pos + blob_len > encoded.size()) {
      return std::nullopt;
    }
    std::vector<uint8_t> blob(encoded.begin() + static_cast<ptrdiff_t>(pos),
                              encoded.begin() + static_cast<ptrdiff_t>(pos + blob_len));
    pos += blob_len;
    result.push_back(DeviceWrappedEpochKey{std::move(dev_id), std::move(blob)});
  }
  if (pos != encoded.size()) {
    return std::nullopt;
  }
  return result;
}

}  // namespace teleneko::shared::crypto

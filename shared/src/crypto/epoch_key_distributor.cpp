/**
 * @file epoch_key_distributor.cpp
 * @brief Implementation of per-device Track A epoch key sealing and binary bundle codec.
 *
 * Cryptographic & wire invariants:
 * - Per-device epoch key wrap (fixed 104 bytes):
 *     `eph_x25519_pub(32) || nonce(24) || XChaCha20-Poly1305_ct+tag(48)`
 *   derived via HKDF-SHA256 with contributory 64-byte salt `eph_pub || device_pub` and
 *   canonical AAD `Canonical("teleneko.v2.epoch_wrap.aad", chat_id, epoch, device_id)`.
 * - Multi-device bundle format: `uint32_be(count <= 1024)` + `[u16(id_len)|id|u16(blob_len)|blob]*`.
 * - Same-account historical key sync (`"TKS1"`, `KEY-3`): Encrypt-then-Sign over Track A
 *   `c_<uuidv7>` keys ONLY (explicitly rejecting `s_*` Track B IDs). Intermediate plaintext
 *   key arrays are scrubbed via `sodium_memzero()` on every exit path.
 */

#include "teleneko/shared/crypto/epoch_key_distributor.hpp"

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstring>

#include "teleneko/shared/crypto/aead_cipher.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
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

namespace {

/// 4-byte wire magic for KEY-3 same-account historical Track A epoch key migration bundles.
constexpr std::array<uint8_t, 4> kHistSyncMagic = {'T', 'K', 'S', '1'};

/// Appends a big-endian 64-bit unsigned integer to `out`.
void append_u64_be(std::vector<uint8_t>& out, uint64_t v) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.push_back(static_cast<uint8_t>((v >> static_cast<unsigned>(shift)) & 0xFFU));
  }
}

/// Bounds-checked big-endian `uint64_t` reader advancing `pos` on success.
bool read_u64_be(std::span<const uint8_t> in, size_t& pos, uint64_t& out) noexcept {
  if (pos + 8U > in.size()) return false;
  uint64_t v = 0;
  for (size_t i = 0; i < 8U; ++i) {
    v = (v << 8U) | static_cast<uint64_t>(in[pos + i]);
  }
  pos += 8U;
  out = v;
  return true;
}

/// Builds AEAD AAD binding a KEY-3 bundle to `(user_id, sender_device_id, target_device_id, created_at_ms)`.
std::vector<uint8_t> build_hist_sync_aad(std::string_view user_id,
                                         std::string_view sender_device_id,
                                         std::string_view target_device_id,
                                         int64_t created_at_ms) {
  protocol::CanonicalSerializer ser("teleneko.v1.hist_key_sync.aad");
  ser.write_string(user_id);
  ser.write_string(sender_device_id);
  ser.write_string(target_device_id);
  ser.write_i64(created_at_ms);
  return ser.bytes();
}

/// Builds Encrypt-then-Sign Ed25519 preimage covering metadata, ephemeral key, nonce, and ciphertext.
std::vector<uint8_t> build_hist_sync_sig_preimage(std::string_view user_id,
                                                  std::string_view sender_device_id,
                                                  std::string_view target_device_id,
                                                  int64_t created_at_ms,
                                                  std::span<const uint8_t> eph_pub,
                                                  std::span<const uint8_t> nonce,
                                                  std::span<const uint8_t> ciphertext) {
  protocol::CanonicalSerializer ser("teleneko.v1.hist_key_sync.sig");
  ser.write_string(user_id);
  ser.write_string(sender_device_id);
  ser.write_string(target_device_id);
  ser.write_i64(created_at_ms);
  ser.write_bytes(eph_pub);
  ser.write_bytes(nonce);
  ser.write_bytes(ciphertext);
  return ser.bytes();
}

}  // namespace

std::optional<std::vector<uint8_t>> EpochKeyDistributor::seal_historical_keys_for_device(
    std::string_view user_id,
    std::string_view sender_device_id,
    const SecureByteBuffer& sender_sign_ed25519_sk,
    std::string_view target_device_id,
    std::span<const uint8_t> target_dh_x25519_pub,
    const std::vector<HistoricalEpochKeyEntry>& entries,
    int64_t created_at_ms) {
  using identity::EntityPrefix;
  using identity::PrefixedUuidV7;
  if (!PrefixedUuidV7::parse_expecting(user_id, EntityPrefix::User).has_value() ||
      !PrefixedUuidV7::parse_expecting(sender_device_id, EntityPrefix::Device).has_value() ||
      !PrefixedUuidV7::parse_expecting(target_device_id, EntityPrefix::Device).has_value() ||
      sender_sign_ed25519_sk.size() != Ed25519KeyPair::kSecretKeyBytes ||
      target_dh_x25519_pub.size() != X25519KeyPair::kKeyBytes ||
      entries.size() > 50000U) {
    return std::nullopt;
  }

  std::vector<uint8_t> plain;
  plain.reserve(4U + entries.size() * 84U);
  append_u32_be(plain, static_cast<uint32_t>(entries.size()));
  for (const auto& entry : entries) {
    // Structural Track B isolation: reject any non-Track-A chat identifier (especially s_*).
    if (!PrefixedUuidV7::parse_expecting(entry.chat_id, EntityPrefix::ChatA).has_value() ||
        entry.chat_id.size() > 128U) {
      if (!plain.empty()) sodium_memzero(plain.data(), plain.size());
      return std::nullopt;
    }
    append_u16_be(plain, static_cast<uint16_t>(entry.chat_id.size()));
    plain.insert(plain.end(), entry.chat_id.begin(), entry.chat_id.end());
    append_u64_be(plain, entry.epoch);
    plain.insert(plain.end(), entry.epoch_key.begin(), entry.epoch_key.end());
  }

  const auto eph = X25519KeyPair::generate();
  const auto shared = x25519_shared_secret(eph.secret_key, target_dh_x25519_pub);
  if (!shared.has_value()) {
    if (!plain.empty()) sodium_memzero(plain.data(), plain.size());
    return std::nullopt;
  }
  const auto aad = build_hist_sync_aad(user_id, sender_device_id, target_device_id, created_at_ms);
  const auto salt = build_epoch_wrap_salt(eph.public_key, target_dh_x25519_pub);
  const auto enc_key = hkdf_sha256(shared->span(), salt, aad, XChaCha20Poly1305Cipher::kKeyBytes);
  if (!enc_key.has_value()) {
    if (!plain.empty()) sodium_memzero(plain.data(), plain.size());
    return std::nullopt;
  }

  const auto nonce = XChaCha20Poly1305Cipher::generate_nonce();
  const auto ct = XChaCha20Poly1305Cipher::encrypt(enc_key->span(), nonce, plain, aad);
  // Zeroize the serialized plaintext epoch-key array immediately after encryption (regardless of outcome).
  if (!plain.empty()) sodium_memzero(plain.data(), plain.size());
  if (!ct.has_value()) {
    return std::nullopt;
  }

  const auto preimage = build_hist_sync_sig_preimage(
      user_id, sender_device_id, target_device_id, created_at_ms, eph.public_key, nonce, *ct);
  const auto sig = ed25519_sign(preimage, sender_sign_ed25519_sk);
  if (!sig.has_value()) {
    return std::nullopt;
  }

  std::vector<uint8_t> out;
  out.reserve(4U + 32U + 24U + 64U + 8U + 4U + sender_device_id.size() + target_device_id.size() +
              ct->size());
  out.insert(out.end(), kHistSyncMagic.begin(), kHistSyncMagic.end());
  out.insert(out.end(), eph.public_key.begin(), eph.public_key.end());
  out.insert(out.end(), nonce.begin(), nonce.end());
  out.insert(out.end(), sig->begin(), sig->end());
  append_u64_be(out, static_cast<uint64_t>(created_at_ms));
  append_u16_be(out, static_cast<uint16_t>(sender_device_id.size()));
  out.insert(out.end(), sender_device_id.begin(), sender_device_id.end());
  append_u16_be(out, static_cast<uint16_t>(target_device_id.size()));
  out.insert(out.end(), target_device_id.begin(), target_device_id.end());
  out.insert(out.end(), ct->begin(), ct->end());
  return out;
}

std::optional<OpenedHistoricalKeyBundle> EpochKeyDistributor::open_historical_keys_for_device(
    std::string_view expected_user_id,
    std::string_view expected_target_device_id,
    const SecureByteBuffer& target_dh_x25519_secret,
    std::span<const uint8_t> expected_sender_sign_ed25519_pub,
    std::span<const uint8_t> sealed_bundle) {
  using identity::EntityPrefix;
  using identity::PrefixedUuidV7;
  constexpr size_t kMinHeader = 4U + 32U + 24U + 64U + 8U + 4U;
  if (sealed_bundle.size() < kMinHeader + XChaCha20Poly1305Cipher::kTagBytes ||
      target_dh_x25519_secret.size() != X25519KeyPair::kKeyBytes ||
      expected_sender_sign_ed25519_pub.size() != Ed25519KeyPair::kPublicKeyBytes) {
    return std::nullopt;
  }
  if (!std::equal(kHistSyncMagic.begin(), kHistSyncMagic.end(), sealed_bundle.begin())) {
    return std::nullopt;
  }

  size_t pos = 4U;
  const auto eph_pub = sealed_bundle.subspan(pos, 32U);
  pos += 32U;
  const auto nonce = sealed_bundle.subspan(pos, 24U);
  pos += 24U;
  const auto sig = sealed_bundle.subspan(pos, 64U);
  pos += 64U;

  uint64_t created_raw = 0;
  uint16_t sender_len = 0;
  if (!read_u64_be(sealed_bundle, pos, created_raw) ||
      !read_u16_be(sealed_bundle, pos, sender_len) || pos + sender_len > sealed_bundle.size()) {
    return std::nullopt;
  }
  std::string sender_device_id(reinterpret_cast<const char*>(sealed_bundle.data() + pos),
                               sender_len);
  pos += sender_len;

  uint16_t target_len = 0;
  if (!read_u16_be(sealed_bundle, pos, target_len) || pos + target_len > sealed_bundle.size()) {
    return std::nullopt;
  }
  std::string target_device_id(reinterpret_cast<const char*>(sealed_bundle.data() + pos),
                               target_len);
  pos += target_len;
  if (target_device_id != expected_target_device_id) {
    return std::nullopt;
  }

  // Verify the originating own device's Ed25519 signature BEFORE performing X25519/AEAD decryption.
  const auto ct = sealed_bundle.subspan(pos);
  const int64_t created_at_ms = static_cast<int64_t>(created_raw);
  const auto preimage = build_hist_sync_sig_preimage(
      expected_user_id, sender_device_id, target_device_id, created_at_ms, eph_pub, nonce, ct);
  if (!ed25519_verify(preimage, sig, expected_sender_sign_ed25519_pub)) {
    return std::nullopt;
  }

  const auto own_kp = X25519KeyPair::from_secret_key(target_dh_x25519_secret.span());
  if (!own_kp.has_value()) return std::nullopt;
  const auto shared = x25519_shared_secret(target_dh_x25519_secret, eph_pub);
  if (!shared.has_value()) return std::nullopt;

  const auto aad =
      build_hist_sync_aad(expected_user_id, sender_device_id, target_device_id, created_at_ms);
  const auto salt = build_epoch_wrap_salt(eph_pub, own_kp->public_key);
  const auto enc_key = hkdf_sha256(shared->span(), salt, aad, XChaCha20Poly1305Cipher::kKeyBytes);
  if (!enc_key.has_value()) return std::nullopt;

  const auto plain = XChaCha20Poly1305Cipher::decrypt(enc_key->span(), nonce, ct, aad);
  if (!plain.has_value()) return std::nullopt;

  size_t ppos = 0;
  uint32_t count = 0;
  if (!read_u32_be(plain->span(), ppos, count) || count > 50000U) {
    return std::nullopt;
  }

  OpenedHistoricalKeyBundle out;
  out.sender_device_id = std::move(sender_device_id);
  out.target_device_id = std::move(target_device_id);
  out.created_at_ms = created_at_ms;
  out.entries.reserve(count);
  for (uint32_t i = 0; i < count; ++i) {
    uint16_t cid_len = 0;
    if (!read_u16_be(plain->span(), ppos, cid_len) || ppos + cid_len > plain->size()) {
      return std::nullopt;
    }
    std::string cid(reinterpret_cast<const char*>(plain->data() + ppos), cid_len);
    ppos += cid_len;
    if (!PrefixedUuidV7::parse_expecting(cid, EntityPrefix::ChatA).has_value()) {
      return std::nullopt;
    }
    uint64_t ep = 0;
    if (!read_u64_be(plain->span(), ppos, ep) || ppos + kEpochKeyBytes > plain->size()) {
      return std::nullopt;
    }
    HistoricalEpochKeyEntry item;
    item.chat_id = std::move(cid);
    item.epoch = ep;
    std::memcpy(item.epoch_key.data(), plain->data() + ppos, kEpochKeyBytes);
    ppos += kEpochKeyBytes;
    out.entries.push_back(std::move(item));
  }
  // Reject trailing unconsumed bytes to guarantee strict canonical framing of decrypted entries.
  if (ppos != plain->size()) {
    return std::nullopt;
  }
  return out;
}

}  // namespace teleneko::shared::crypto

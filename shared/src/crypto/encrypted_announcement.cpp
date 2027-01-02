/**
 * @file encrypted_announcement.cpp
 * @brief Implementation of E2EE + Ed25519-signed Track A group announcements (`ST-6`).
 *
 * Wire layout (`"TKA1"` outer blob):
 *   `"TKA1"(4) || epoch(8 BE) || created_at_ms(8 BE) || u16(sender_id) || sender_id ||
 *    u16(sender_device_id) || sender_device_id || nonce(24) || xchacha20poly1305_ct(body_payload)`
 *
 * Encrypted inner plaintext layout:
 *   `u32(body) || body || has_gpg(1) || [u16(fpr) || fpr || u32(sig) || sig]`
 *
 * Security invariants:
 * - Encrypt-then-Sign: Ed25519 signature covers `Canonical("teleneko.v1.track_a.announcement.sig",
 *   chat_id, announcement_id, blob)` and is verified BEFORE parsing or decrypting ciphertext.
 * - AEAD AAD binds `(chat_id, announcement_id, epoch, sender_id, sender_device_id, created_at_ms)`
 *   so unencrypted header routing fields cannot be tampered with without breaking Poly1305.
 */

#include "teleneko/shared/crypto/encrypted_announcement.hpp"

#include <limits>

#include "teleneko/shared/crypto/aead_cipher.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::shared::crypto {

namespace {

/// 4-byte wire magic identifying a Track A v1 encrypted announcement blob.
constexpr std::array<uint8_t, 4> kMagic = {'T', 'K', 'A', '1'};

/// Appends a big-endian 64-bit unsigned integer to `out`.
void write_u64_be(std::vector<uint8_t>& out, uint64_t v) {
  for (int i = 7; i >= 0; --i) {
    out.push_back(static_cast<uint8_t>((v >> static_cast<uint32_t>(i * 8)) & 0xFFU));
  }
}

/// Bounds-checked big-endian `uint64_t` reader advancing `off` on success.
bool read_u64_be(std::span<const uint8_t> in, size_t& off, uint64_t& out) {
  if (off + 8U > in.size()) return false;
  uint64_t v = 0;
  for (size_t i = 0; i < 8U; ++i) {
    v = (v << 8U) | static_cast<uint64_t>(in[off + i]);
  }
  off += 8U;
  out = v;
  return true;
}

/// Appends a `uint16_be`-prefixed string; fails if `s.size() > UINT16_MAX`.
bool write_str16(std::vector<uint8_t>& out, std::string_view s) {
  if (s.size() > std::numeric_limits<uint16_t>::max()) return false;
  const uint16_t len = static_cast<uint16_t>(s.size());
  out.push_back(static_cast<uint8_t>((len >> 8U) & 0xFFU));
  out.push_back(static_cast<uint8_t>(len & 0xFFU));
  out.insert(out.end(), s.begin(), s.end());
  return true;
}

/// Bounds-checked `uint16_be`-prefixed string reader advancing `off` on success.
bool read_str16(std::span<const uint8_t> in, size_t& off, std::string& out) {
  if (off + 2U > in.size()) return false;
  const size_t len = (static_cast<size_t>(in[off]) << 8U) | static_cast<size_t>(in[off + 1U]);
  off += 2U;
  if (off + len > in.size()) return false;
  out.assign(reinterpret_cast<const char*>(in.data() + off), len);
  off += len;
  return true;
}

/// Appends a `uint32_be`-prefixed string; fails if `s.size() > UINT32_MAX`.
bool write_str32(std::vector<uint8_t>& out, std::string_view s) {
  if (s.size() > std::numeric_limits<uint32_t>::max()) return false;
  const uint32_t len = static_cast<uint32_t>(s.size());
  out.push_back(static_cast<uint8_t>((len >> 24U) & 0xFFU));
  out.push_back(static_cast<uint8_t>((len >> 16U) & 0xFFU));
  out.push_back(static_cast<uint8_t>((len >> 8U) & 0xFFU));
  out.push_back(static_cast<uint8_t>(len & 0xFFU));
  out.insert(out.end(), s.begin(), s.end());
  return true;
}

/// Bounds-checked `uint32_be`-prefixed string reader advancing `off` on success.
bool read_str32(std::span<const uint8_t> in, size_t& off, std::string& out) {
  if (off + 4U > in.size()) return false;
  const size_t len = (static_cast<size_t>(in[off]) << 24U) |
                     (static_cast<size_t>(in[off + 1U]) << 16U) |
                     (static_cast<size_t>(in[off + 2U]) << 8U) |
                     static_cast<size_t>(in[off + 3U]);
  off += 4U;
  if (off + len > in.size()) return false;
  out.assign(reinterpret_cast<const char*>(in.data() + off), len);
  off += len;
  return true;
}

/// Builds domain-separated AEAD AAD binding all announcement routing metadata to the ciphertext.
std::vector<uint8_t> build_announcement_aad(std::string_view chat_id,
                                            std::string_view announcement_id,
                                            uint64_t epoch,
                                            std::string_view sender_id,
                                            std::string_view sender_device_id,
                                            int64_t created_at_ms) {
  protocol::CanonicalSerializer ser("teleneko.v1.track_a.announcement");
  ser.write_string(chat_id);
  ser.write_string(announcement_id);
  ser.write_u64(epoch);
  ser.write_string(sender_id);
  ser.write_string(sender_device_id);
  ser.write_i64(created_at_ms);
  return std::vector<uint8_t>(ser.span().begin(), ser.span().end());
}

/// Builds the Encrypt-then-Sign Ed25519 preimage covering `(chat_id, announcement_id, blob)`.
std::vector<uint8_t> build_announcement_sig_preimage(std::string_view chat_id,
                                                     std::string_view announcement_id,
                                                     std::span<const uint8_t> blob) {
  protocol::CanonicalSerializer ser("teleneko.v1.track_a.announcement.sig");
  ser.write_string(chat_id);
  ser.write_string(announcement_id);
  ser.write_bytes(blob);
  return std::vector<uint8_t>(ser.span().begin(), ser.span().end());
}

}  // namespace

bool EncryptedAnnouncementCodec::is_encrypted_announcement_blob(
    std::span<const uint8_t> blob) noexcept {
  return blob.size() >= kMagic.size() + 16U + 4U + XChaCha20Poly1305Cipher::kNonceBytes +
                            XChaCha20Poly1305Cipher::kTagBytes &&
         blob[0] == kMagic[0] && blob[1] == kMagic[1] && blob[2] == kMagic[2] &&
         blob[3] == kMagic[3];
}

std::optional<SealedAnnouncement> EncryptedAnnouncementCodec::seal(
    std::string_view chat_id,
    std::string_view announcement_id,
    uint64_t epoch,
    std::string_view sender_id,
    std::string_view sender_device_id,
    int64_t created_at_ms,
    std::string_view body,
    std::span<const uint8_t> epoch_key,
    const SecureByteBuffer& sender_ed25519_sk,
    std::optional<protocol::GpgSignature> gpg_signature) {
  if (chat_id.empty() || announcement_id.empty() || epoch == 0 || sender_id.empty() ||
      epoch_key.size() != XChaCha20Poly1305Cipher::kKeyBytes ||
      sender_ed25519_sk.size() != Ed25519KeyPair::kSecretKeyBytes) {
    return std::nullopt;
  }

  std::vector<uint8_t> inner_bytes;
  inner_bytes.reserve(5U + body.size() +
                      (gpg_signature.has_value()
                           ? (6U + gpg_signature->key_fingerprint.size() +
                              gpg_signature->armored_signature.size())
                           : 0U));
  if (!write_str32(inner_bytes, body)) {
    return std::nullopt;
  }
  if (gpg_signature.has_value()) {
    inner_bytes.push_back(1U);
    if (!write_str16(inner_bytes, gpg_signature->key_fingerprint) ||
        !write_str32(inner_bytes, gpg_signature->armored_signature)) {
      return std::nullopt;
    }
  } else {
    inner_bytes.push_back(0U);
  }
  const auto nonce = XChaCha20Poly1305Cipher::generate_nonce();
  const auto aad = build_announcement_aad(chat_id, announcement_id, epoch, sender_id,
                                          sender_device_id, created_at_ms);
  const auto ct = XChaCha20Poly1305Cipher::encrypt(epoch_key, nonce, inner_bytes, aad);
  if (!ct.has_value()) {
    return std::nullopt;
  }

  std::vector<uint8_t> blob;
  blob.reserve(kMagic.size() + 16U + 4U + sender_id.size() + sender_device_id.size() +
               nonce.size() + ct->size());
  blob.insert(blob.end(), kMagic.begin(), kMagic.end());
  write_u64_be(blob, epoch);
  write_u64_be(blob, static_cast<uint64_t>(created_at_ms));
  if (!write_str16(blob, sender_id) || !write_str16(blob, sender_device_id)) {
    return std::nullopt;
  }
  blob.insert(blob.end(), nonce.begin(), nonce.end());
  blob.insert(blob.end(), ct->begin(), ct->end());

  const auto preimage = build_announcement_sig_preimage(chat_id, announcement_id, blob);
  const auto sig = ed25519_sign(preimage, sender_ed25519_sk);
  if (!sig.has_value()) {
    return std::nullopt;
  }
  return SealedAnnouncement{std::move(blob), *sig};
}

std::optional<OpenedAnnouncement> EncryptedAnnouncementCodec::peek_metadata(
    std::span<const uint8_t> blob) {
  if (!is_encrypted_announcement_blob(blob)) {
    return std::nullopt;
  }
  size_t off = kMagic.size();
  uint64_t epoch = 0;
  uint64_t created_u64 = 0;
  OpenedAnnouncement out;
  if (!read_u64_be(blob, off, epoch) || !read_u64_be(blob, off, created_u64) ||
      !read_str16(blob, off, out.sender_id) || !read_str16(blob, off, out.sender_device_id)) {
    return std::nullopt;
  }
  if (off + XChaCha20Poly1305Cipher::kNonceBytes + XChaCha20Poly1305Cipher::kTagBytes >
      blob.size()) {
    return std::nullopt;
  }
  out.epoch = epoch;
  out.created_at_ms = static_cast<int64_t>(created_u64);
  return out;
}

std::optional<OpenedAnnouncement> EncryptedAnnouncementCodec::open_and_verify(
    std::string_view chat_id,
    std::string_view announcement_id,
    std::span<const uint8_t> blob,
    std::span<const uint8_t> sig,
    std::span<const uint8_t> epoch_key,
    std::span<const uint8_t> sender_device_ed25519_pub) {
  if (chat_id.empty() || announcement_id.empty() || !is_encrypted_announcement_blob(blob) ||
      sig.size() != Ed25519KeyPair::kSignatureBytes ||
      epoch_key.size() != XChaCha20Poly1305Cipher::kKeyBytes ||
      sender_device_ed25519_pub.size() != Ed25519KeyPair::kPublicKeyBytes) {
    return std::nullopt;
  }

  // 1. Verify sender's Ed25519 signature over `(chat_id, announcement_id, blob)` FIRST.
  const auto preimage = build_announcement_sig_preimage(chat_id, announcement_id, blob);
  if (!ed25519_verify(preimage, sig, sender_device_ed25519_pub)) {
    return std::nullopt;
  }

  // 2. Parse header fields and authenticate+decrypt ciphertext with chat epoch key & AAD.
  size_t off = kMagic.size();
  uint64_t epoch = 0;
  uint64_t created_u64 = 0;
  OpenedAnnouncement out;
  if (!read_u64_be(blob, off, epoch) || !read_u64_be(blob, off, created_u64) ||
      !read_str16(blob, off, out.sender_id) || !read_str16(blob, off, out.sender_device_id)) {
    return std::nullopt;
  }
  if (off + XChaCha20Poly1305Cipher::kNonceBytes + XChaCha20Poly1305Cipher::kTagBytes >
      blob.size()) {
    return std::nullopt;
  }
  out.epoch = epoch;
  out.created_at_ms = static_cast<int64_t>(created_u64);

  const auto nonce = blob.subspan(off, XChaCha20Poly1305Cipher::kNonceBytes);
  const auto ct = blob.subspan(off + XChaCha20Poly1305Cipher::kNonceBytes);
  const auto aad = build_announcement_aad(chat_id, announcement_id, out.epoch, out.sender_id,
                                          out.sender_device_id, out.created_at_ms);
  const auto pt = XChaCha20Poly1305Cipher::decrypt(epoch_key, nonce, ct, aad);
  if (!pt.has_value()) {
    return std::nullopt;
  }

  size_t pt_off = 0;
  if (!read_str32(pt->span(), pt_off, out.body) || pt_off >= pt->size()) {
    return std::nullopt;
  }
  const uint8_t has_gpg = pt->span()[pt_off++];
  if (has_gpg == 1U) {
    protocol::GpgSignature gsig;
    if (!read_str16(pt->span(), pt_off, gsig.key_fingerprint) ||
        !read_str32(pt->span(), pt_off, gsig.armored_signature)) {
      return std::nullopt;
    }
    out.gpg_signature = std::move(gsig);
  } else if (has_gpg != 0U) {
    return std::nullopt;
  }
  // Reject trailing unconsumed bytes inside the decrypted payload to enforce strict framing.
  if (pt_off != pt->size()) {
    return std::nullopt;
  }
  return out;
}

}  // namespace teleneko::shared::crypto

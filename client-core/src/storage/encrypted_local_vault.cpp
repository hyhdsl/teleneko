/**
 * @file encrypted_local_vault.cpp
 * @brief Implementation of `"TKV1"` Argon2id + XChaCha20-Poly1305 encrypted local vault
 *        serialization, backward-compatible `EXT1`/`EXT2`/`EXT3` trailing extensions,
 *        structural Track B (`s_*`) refusal, TOFU pin persistence (`DB-1`/`DB-2`/`GPG-4`/
 *        `KEY-2`/`KEY-6`), and atomic `0600` filesystem persistence.
 */

#include "teleneko/client/storage/encrypted_local_vault.hpp"

#include <sodium.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <limits>
#include <unordered_set>

#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "teleneko/shared/crypto/aead_cipher.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"

namespace teleneko::client::storage {

namespace {

using shared::crypto::SecureByteBuffer;
using shared::crypto::XChaCha20Poly1305Cipher;
using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;

bool set_err(std::string* out, const char* msg) noexcept {
  if (out != nullptr) *out = msg;
  return false;
}

void write_u16_be(std::vector<uint8_t>& buf, uint16_t v) {
  buf.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
  buf.push_back(static_cast<uint8_t>(v & 0xFFU));
}

void write_u32_be(std::vector<uint8_t>& buf, uint32_t v) {
  buf.push_back(static_cast<uint8_t>((v >> 24U) & 0xFFU));
  buf.push_back(static_cast<uint8_t>((v >> 16U) & 0xFFU));
  buf.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
  buf.push_back(static_cast<uint8_t>(v & 0xFFU));
}

void write_u64_be(std::vector<uint8_t>& buf, uint64_t v) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    buf.push_back(static_cast<uint8_t>((v >> static_cast<unsigned>(shift)) & 0xFFU));
  }
}

void write_str(std::vector<uint8_t>& buf, const std::string& s) {
  write_u32_be(buf, static_cast<uint32_t>(s.size()));
  buf.insert(buf.end(), s.begin(), s.end());
}

bool read_u16_be(std::span<const uint8_t> in, size_t& pos, uint16_t& out) noexcept {
  if (pos + 2U > in.size()) return false;
  out = static_cast<uint16_t>((static_cast<uint16_t>(in[pos]) << 8U) | in[pos + 1U]);
  pos += 2U;
  return true;
}

bool read_u32_be(std::span<const uint8_t> in, size_t& pos, uint32_t& out) noexcept {
  if (pos + 4U > in.size()) return false;
  out = (static_cast<uint32_t>(in[pos]) << 24U) |
        (static_cast<uint32_t>(in[pos + 1U]) << 16U) |
        (static_cast<uint32_t>(in[pos + 2U]) << 8U) |
        static_cast<uint32_t>(in[pos + 3U]);
  pos += 4U;
  return true;
}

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

bool read_str(std::span<const uint8_t> in, size_t& pos, std::string& out, size_t max_len = 4096U) {
  uint32_t len = 0;
  if (!read_u32_be(in, pos, len) || len > max_len || pos + len > in.size()) return false;
  out.assign(reinterpret_cast<const char*>(in.data() + pos), len);
  pos += len;
  return true;
}

bool read_fixed32(std::span<const uint8_t> in, size_t& pos, std::array<uint8_t, 32>& out) noexcept {
  if (pos + 32U > in.size()) return false;
  std::memcpy(out.data(), in.data() + pos, 32U);
  pos += 32U;
  return true;
}

bool read_fixed64(std::span<const uint8_t> in, size_t& pos, std::array<uint8_t, 64>& out) noexcept {
  if (pos + 64U > in.size()) return false;
  std::memcpy(out.data(), in.data() + pos, 64U);
  pos += 64U;
  return true;
}

bool is_valid_hex_string(std::string_view s, size_t expected_len) noexcept {
  if (s.size() != expected_len) return false;
  for (char c : s) {
    const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    if (!ok) return false;
  }
  return true;
}

bool is_valid_gpg_fingerprint_hex(std::string_view s) noexcept {
  return is_valid_hex_string(s, 40U) || is_valid_hex_string(s, 64U);
}

/** @brief Builds domain-separated AEAD AAD binding the random Argon2id salt into the tag. */
std::vector<uint8_t> build_aad(std::span<const uint8_t> salt) {
  static constexpr std::string_view kPrefix = "teleneko.v1.local_vault|";
  std::vector<uint8_t> aad;
  aad.reserve(kPrefix.size() + salt.size());
  aad.insert(aad.end(), kPrefix.begin(), kPrefix.end());
  aad.insert(aad.end(), salt.begin(), salt.end());
  return aad;
}

/**
 * @brief Derives a 256-bit vault encryption key from @p passphrase and a 16-byte random @p salt
 *        using libsodium Argon2id13 (`OPSLIMIT_INTERACTIVE` / `MEMLIMIT_INTERACTIVE`).
 */
std::optional<SecureByteBuffer> derive_vault_key(std::string_view passphrase,
                                                 std::span<const uint8_t> salt) {
  if (sodium_init() < 0) return std::nullopt;
  if (passphrase.empty() || salt.size() != crypto_pwhash_SALTBYTES) return std::nullopt;
  SecureByteBuffer key(XChaCha20Poly1305Cipher::kKeyBytes);
  if (crypto_pwhash(key.data(), key.size(), passphrase.data(), passphrase.size(), salt.data(),
                    crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
                    crypto_pwhash_ALG_ARGON2ID13) != 0) {
    return std::nullopt;
  }
  return key;
}

/**
 * @brief Serializes `LocalVaultData` into big-endian binary plaintext:
 *        base v1 header + Track A chat keys, followed by optional ordered trailers
 *        `EXT1` (drafts & historical keys), `EXT2` (single SPKI + TOFU device pins),
 *        and `EXT3` (`DB-1` audit policy, `DB-2` Merkle checkpoints, `GPG-4` GPG pins,
 *        `KEY-2` trusted peer devices, `KEY-6` multi-SPKI pin set).
 */
std::vector<uint8_t> serialize_plaintext(const LocalVaultData& data) {
  std::vector<uint8_t> buf;
  buf.reserve(512U + data.track_a_chats.size() * 96U);
  write_str(buf, data.server_host);
  write_u16_be(buf, data.server_port);
  write_str(buf, data.user_id);
  write_str(buf, data.username);
  write_str(buf, data.device_id);
  write_str(buf, data.device_name);
  buf.insert(buf.end(), data.device_sign_ed25519_seed.begin(), data.device_sign_ed25519_seed.end());
  buf.insert(buf.end(), data.device_dh_x25519_secret.begin(), data.device_dh_x25519_secret.end());
  buf.insert(buf.end(), data.server_checkpoint_ed25519_pub.begin(),
             data.server_checkpoint_ed25519_pub.end());
  write_u32_be(buf, static_cast<uint32_t>(data.track_a_chats.size()));
  for (const auto& chat : data.track_a_chats) {
    write_str(buf, chat.chat_id);
    write_u64_be(buf, chat.epoch);
    buf.insert(buf.end(), chat.epoch_key.begin(), chat.epoch_key.end());
    write_u64_be(buf, chat.last_synced_seq);
  }
  // Optional backward-compatible EXT1 trailer for drafts and historical epoch keys.
  if (!data.chat_drafts.empty() || !data.historical_epoch_keys.empty()) {
    static constexpr std::array<uint8_t, 4> kExt1Magic = {'E', 'X', 'T', '1'};
    buf.insert(buf.end(), kExt1Magic.begin(), kExt1Magic.end());
    write_u32_be(buf, static_cast<uint32_t>(data.chat_drafts.size()));
    for (const auto& draft : data.chat_drafts) {
      write_str(buf, draft.chat_id);
      write_str(buf, draft.draft_text);
    }
    write_u32_be(buf, static_cast<uint32_t>(data.historical_epoch_keys.size()));
    for (const auto& hk : data.historical_epoch_keys) {
      write_str(buf, hk.chat_id);
      write_u64_be(buf, hk.epoch);
      buf.insert(buf.end(), hk.epoch_key.begin(), hk.epoch_key.end());
    }
  }
  // Optional backward-compatible EXT2 trailer for persisted TOFU device signing keys and SPKI pin.
  if (!data.pinned_device_keys.empty() || !data.pinned_server_spki_sha256.empty()) {
    static constexpr std::array<uint8_t, 4> kExt2Magic = {'E', 'X', 'T', '2'};
    buf.insert(buf.end(), kExt2Magic.begin(), kExt2Magic.end());
    write_str(buf, data.pinned_server_spki_sha256);
    write_u32_be(buf, static_cast<uint32_t>(data.pinned_device_keys.size()));
    for (const auto& pk : data.pinned_device_keys) {
      write_str(buf, pk.user_id);
      write_str(buf, pk.device_id);
      buf.insert(buf.end(), pk.sign_ed25519_pub.begin(), pk.sign_ed25519_pub.end());
    }
  }
  // Optional backward-compatible EXT3 trailer for consolidated Batch 4 security pins:
  // AuditPolicyConfig (DB-1), Merkle checkpoints (DB-2), GPG TOFU (GPG-4),
  // trusted peer devices (KEY-2), and multi-SPKI TLS pins (KEY-6).
  if (data.pinned_audit_policy.has_value() || !data.pinned_merkle_checkpoints.empty() ||
      !data.pinned_gpg_keys.empty() || !data.trusted_peer_devices.empty() ||
      !data.pinned_server_spki_sha256s.empty()) {
    static constexpr std::array<uint8_t, 4> kExt3Magic = {'E', 'X', 'T', '3'};
    buf.insert(buf.end(), kExt3Magic.begin(), kExt3Magic.end());
    // 1. Pinned AuditPolicyConfig (DB-1)
    if (data.pinned_audit_policy.has_value()) {
      buf.push_back(1U);
      write_u32_be(buf, data.pinned_audit_policy->audit_key_version);
      write_str(buf, data.pinned_audit_policy->mode);
      write_u32_be(buf, static_cast<uint32_t>(data.pinned_audit_policy->auditors.size()));
      for (const auto& aud : data.pinned_audit_policy->auditors) {
        write_str(buf, aud.auditor_id);
        buf.insert(buf.end(), aud.tak_x25519_pub.begin(), aud.tak_x25519_pub.end());
      }
    } else {
      buf.push_back(0U);
    }
    // 2. Pinned Merkle Checkpoints (DB-2)
    write_u32_be(buf, static_cast<uint32_t>(data.pinned_merkle_checkpoints.size()));
    for (const auto& ckpt : data.pinned_merkle_checkpoints) {
      write_str(buf, ckpt.chat_id);
      write_u64_be(buf, ckpt.checkpoint_seq);
      write_u64_be(buf, ckpt.epoch);
      write_u64_be(buf, ckpt.range_start_seq);
      write_u64_be(buf, ckpt.range_end_seq);
      buf.insert(buf.end(), ckpt.prev_checkpoint_hash.begin(), ckpt.prev_checkpoint_hash.end());
      buf.insert(buf.end(), ckpt.merkle_root.begin(), ckpt.merkle_root.end());
      buf.insert(buf.end(), ckpt.checkpoint_hash.begin(), ckpt.checkpoint_hash.end());
      buf.insert(buf.end(), ckpt.server_sig.begin(), ckpt.server_sig.end());
      write_u64_be(buf, static_cast<uint64_t>(ckpt.created_at_ms));
    }
    // 3. Pinned Peer GPG Fingerprints (GPG-4)
    write_u32_be(buf, static_cast<uint32_t>(data.pinned_gpg_keys.size()));
    for (const auto& gpg : data.pinned_gpg_keys) {
      write_str(buf, gpg.user_id);
      write_str(buf, gpg.fingerprint);
      write_u64_be(buf, static_cast<uint64_t>(gpg.pinned_at_ms));
    }
    // 4. Trusted Peer Active Devices (KEY-2)
    write_u32_be(buf, static_cast<uint32_t>(data.trusted_peer_devices.size()));
    for (const auto& dev : data.trusted_peer_devices) {
      write_str(buf, dev.user_id);
      write_str(buf, dev.device_id);
      buf.insert(buf.end(), dev.sign_ed25519_pub.begin(), dev.sign_ed25519_pub.end());
      buf.insert(buf.end(), dev.dh_x25519_pub.begin(), dev.dh_x25519_pub.end());
    }
    // 5. Multi-SPKI TLS Pin Set (KEY-6)
    write_u32_be(buf, static_cast<uint32_t>(data.pinned_server_spki_sha256s.size()));
    for (const auto& pin : data.pinned_server_spki_sha256s) {
      write_str(buf, pin);
    }
  }
  return buf;
}

/**
 * @brief Parses decrypted vault plaintext, accepting base v1 payloads as well as any
 *        valid ordered subset of `EXT1`, `EXT2`, and `EXT3` trailing blocks while
 *        enforcing strict count caps and rejecting trailing garbage bytes.
 */
std::optional<LocalVaultData> deserialize_plaintext(std::span<const uint8_t> in) {
  size_t pos = 0;
  LocalVaultData data;
  // Base v1 section: server target, identity metadata, static device private keys,
  // pinned server checkpoint Ed25519 key, and active Track A chat epoch keys.
  if (!read_str(in, pos, data.server_host) || !read_u16_be(in, pos, data.server_port) ||
      !read_str(in, pos, data.user_id) || !read_str(in, pos, data.username) ||
      !read_str(in, pos, data.device_id) || !read_str(in, pos, data.device_name) ||
      !read_fixed32(in, pos, data.device_sign_ed25519_seed) ||
      !read_fixed32(in, pos, data.device_dh_x25519_secret) ||
      !read_fixed32(in, pos, data.server_checkpoint_ed25519_pub)) {
    return std::nullopt;
  }
  uint32_t chat_count = 0;
  if (!read_u32_be(in, pos, chat_count) || chat_count > 100000U) {
    return std::nullopt;
  }
  data.track_a_chats.reserve(chat_count);
  for (uint32_t i = 0; i < chat_count; ++i) {
    VaultTrackAChatKeyState item;
    if (!read_str(in, pos, item.chat_id) || !read_u64_be(in, pos, item.epoch) ||
        !read_fixed32(in, pos, item.epoch_key) || !read_u64_be(in, pos, item.last_synced_seq)) {
      return std::nullopt;
    }
    data.track_a_chats.push_back(std::move(item));
  }
  // Parse optional trailing extensions in canonical order: EXT1 -> EXT2 -> EXT3.
  // Older vaults without extensions end cleanly at `pos == in.size()`.
  if (pos < in.size()) {
    static constexpr std::array<uint8_t, 4> kExt1Magic = {'E', 'X', 'T', '1'};
    static constexpr std::array<uint8_t, 4> kExt2Magic = {'E', 'X', 'T', '2'};
    static constexpr std::array<uint8_t, 4> kExt3Magic = {'E', 'X', 'T', '3'};
    // Optional EXT1 block: unsent Track A chat drafts + retained historical epoch keys.
    if (pos + 4U <= in.size() &&
        std::equal(kExt1Magic.begin(), kExt1Magic.end(),
                   in.begin() + static_cast<std::ptrdiff_t>(pos))) {
      pos += 4U;
      uint32_t draft_count = 0;
      if (!read_u32_be(in, pos, draft_count) || draft_count > 100000U) {
        return std::nullopt;
      }
      data.chat_drafts.reserve(draft_count);
      for (uint32_t i = 0; i < draft_count; ++i) {
        VaultChatDraft d;
        if (!read_str(in, pos, d.chat_id) || !read_str(in, pos, d.draft_text, 65536U)) {
          return std::nullopt;
        }
        data.chat_drafts.push_back(std::move(d));
      }
      uint32_t hist_count = 0;
      if (!read_u32_be(in, pos, hist_count) || hist_count > 500000U) {
        return std::nullopt;
      }
      data.historical_epoch_keys.reserve(hist_count);
      for (uint32_t i = 0; i < hist_count; ++i) {
        VaultHistoricalEpochKey hk;
        if (!read_str(in, pos, hk.chat_id) || !read_u64_be(in, pos, hk.epoch) ||
            !read_fixed32(in, pos, hk.epoch_key)) {
          return std::nullopt;
        }
        data.historical_epoch_keys.push_back(std::move(hk));
      }
    }
    // Optional EXT2 block: legacy single SPKI TLS pin + TOFU Ed25519 device signing pins.
    if (pos + 4U <= in.size() &&
        std::equal(kExt2Magic.begin(), kExt2Magic.end(),
                   in.begin() + static_cast<std::ptrdiff_t>(pos))) {
      pos += 4U;
      if (!read_str(in, pos, data.pinned_server_spki_sha256, 128U)) {
        return std::nullopt;
      }
      uint32_t pin_count = 0;
      if (!read_u32_be(in, pos, pin_count) || pin_count > 100000U) {
        return std::nullopt;
      }
      data.pinned_device_keys.reserve(pin_count);
      for (uint32_t i = 0; i < pin_count; ++i) {
        VaultPinnedDeviceKey pk;
        if (!read_str(in, pos, pk.user_id) || !read_str(in, pos, pk.device_id) ||
            !read_fixed32(in, pos, pk.sign_ed25519_pub)) {
          return std::nullopt;
        }
        data.pinned_device_keys.push_back(std::move(pk));
      }
    }
    // Optional EXT3 block: DB-1 audit policy, DB-2 Merkle checkpoints, GPG-4 peer GPG
    // fingerprints, KEY-2 trusted peer devices, and KEY-6 multi-SPKI pin set.
    if (pos < in.size()) {
      if (pos + 4U > in.size() ||
          !std::equal(kExt3Magic.begin(), kExt3Magic.end(),
                      in.begin() + static_cast<std::ptrdiff_t>(pos))) {
        return std::nullopt;
      }
      pos += 4U;
      if (pos >= in.size()) return std::nullopt;
      const uint8_t has_audit_policy = in[pos++];
      if (has_audit_policy == 1U) {
        VaultPinnedAuditPolicy pol;
        uint32_t aud_count = 0;
        if (!read_u32_be(in, pos, pol.audit_key_version) || !read_str(in, pos, pol.mode, 32U) ||
            !read_u32_be(in, pos, aud_count) || aud_count > 64U) {
          return std::nullopt;
        }
        pol.auditors.reserve(aud_count);
        for (uint32_t i = 0; i < aud_count; ++i) {
          VaultPinnedAuditorKey aud;
          if (!read_str(in, pos, aud.auditor_id, 128U) ||
              !read_fixed32(in, pos, aud.tak_x25519_pub)) {
            return std::nullopt;
          }
          pol.auditors.push_back(std::move(aud));
        }
        data.pinned_audit_policy = std::move(pol);
      } else if (has_audit_policy != 0U) {
        return std::nullopt;
      }

      uint32_t ckpt_count = 0;
      if (!read_u32_be(in, pos, ckpt_count) || ckpt_count > 100000U) {
        return std::nullopt;
      }
      data.pinned_merkle_checkpoints.reserve(ckpt_count);
      for (uint32_t i = 0; i < ckpt_count; ++i) {
        VaultPinnedMerkleCheckpoint ckpt;
        uint64_t created_raw = 0;
        if (!read_str(in, pos, ckpt.chat_id) || !read_u64_be(in, pos, ckpt.checkpoint_seq) ||
            !read_u64_be(in, pos, ckpt.epoch) || !read_u64_be(in, pos, ckpt.range_start_seq) ||
            !read_u64_be(in, pos, ckpt.range_end_seq) ||
            !read_fixed32(in, pos, ckpt.prev_checkpoint_hash) ||
            !read_fixed32(in, pos, ckpt.merkle_root) ||
            !read_fixed32(in, pos, ckpt.checkpoint_hash) ||
            !read_fixed64(in, pos, ckpt.server_sig) || !read_u64_be(in, pos, created_raw)) {
          return std::nullopt;
        }
        ckpt.created_at_ms = static_cast<int64_t>(created_raw);
        data.pinned_merkle_checkpoints.push_back(std::move(ckpt));
      }

      uint32_t gpg_count = 0;
      if (!read_u32_be(in, pos, gpg_count) || gpg_count > 100000U) {
        return std::nullopt;
      }
      data.pinned_gpg_keys.reserve(gpg_count);
      for (uint32_t i = 0; i < gpg_count; ++i) {
        VaultPinnedGpgKey gpg;
        uint64_t pinned_raw = 0;
        if (!read_str(in, pos, gpg.user_id) || !read_str(in, pos, gpg.fingerprint, 128U) ||
            !read_u64_be(in, pos, pinned_raw)) {
          return std::nullopt;
        }
        gpg.pinned_at_ms = static_cast<int64_t>(pinned_raw);
        data.pinned_gpg_keys.push_back(std::move(gpg));
      }

      uint32_t peer_dev_count = 0;
      if (!read_u32_be(in, pos, peer_dev_count) || peer_dev_count > 100000U) {
        return std::nullopt;
      }
      data.trusted_peer_devices.reserve(peer_dev_count);
      for (uint32_t i = 0; i < peer_dev_count; ++i) {
        VaultTrustedPeerDevice dev;
        if (!read_str(in, pos, dev.user_id) || !read_str(in, pos, dev.device_id) ||
            !read_fixed32(in, pos, dev.sign_ed25519_pub) ||
            !read_fixed32(in, pos, dev.dh_x25519_pub)) {
          return std::nullopt;
        }
        data.trusted_peer_devices.push_back(std::move(dev));
      }

      uint32_t spki_count = 0;
      if (!read_u32_be(in, pos, spki_count) || spki_count > 32U) {
        return std::nullopt;
      }
      data.pinned_server_spki_sha256s.reserve(spki_count);
      for (uint32_t i = 0; i < spki_count; ++i) {
        std::string pin;
        if (!read_str(in, pos, pin, 128U)) {
          return std::nullopt;
        }
        data.pinned_server_spki_sha256s.push_back(std::move(pin));
      }
    }
  }
  if (pos != in.size()) {
    return std::nullopt;
  }
  return data;
}

}  // namespace

std::vector<std::string> LocalVaultData::effective_pinned_spki_sha256s() const {
  std::vector<std::string> out;
  std::unordered_set<std::string> seen;
  auto push_unique = [&](const std::string& raw) {
    if (raw.empty()) return;
    std::string lower;
    lower.reserve(raw.size());
    for (char c : raw) {
      lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    if (seen.insert(lower).second) {
      out.push_back(std::move(lower));
    }
  };
  push_unique(pinned_server_spki_sha256);
  for (const auto& pin : pinned_server_spki_sha256s) {
    push_unique(pin);
  }
  return out;
}

bool EncryptedLocalVault::validate(const LocalVaultData& data, std::string* error_out) noexcept {
  if (!data.user_id.empty() &&
      !PrefixedUuidV7::parse_expecting(data.user_id, EntityPrefix::User).has_value()) {
    return set_err(error_out, "vault user_id must be empty or a valid u_<uuidv7>");
  }
  if (!data.device_id.empty() &&
      !PrefixedUuidV7::parse_expecting(data.device_id, EntityPrefix::Device).has_value()) {
    return set_err(error_out, "vault device_id must be empty or a valid d_<uuidv7>");
  }
  for (const auto& chat : data.track_a_chats) {
    // Structural Track B isolation: reject any non-Track-A chat identifier (especially s_*).
    if (!PrefixedUuidV7::parse_expecting(chat.chat_id, EntityPrefix::ChatA).has_value()) {
      return set_err(error_out, "vault track_a_chats must contain only valid c_<uuidv7> IDs");
    }
  }
  for (const auto& draft : data.chat_drafts) {
    if (!PrefixedUuidV7::parse_expecting(draft.chat_id, EntityPrefix::ChatA).has_value()) {
      return set_err(error_out, "vault chat_drafts must contain only valid c_<uuidv7> IDs");
    }
  }
  for (const auto& hk : data.historical_epoch_keys) {
    if (!PrefixedUuidV7::parse_expecting(hk.chat_id, EntityPrefix::ChatA).has_value()) {
      return set_err(error_out, "vault historical_epoch_keys must contain only valid c_<uuidv7> IDs");
    }
  }
  for (const auto& pk : data.pinned_device_keys) {
    if (!PrefixedUuidV7::parse_expecting(pk.user_id, EntityPrefix::User).has_value() ||
        !PrefixedUuidV7::parse_expecting(pk.device_id, EntityPrefix::Device).has_value()) {
      return set_err(error_out, "vault pinned_device_keys must carry valid u_<uuidv7> and d_<uuidv7> IDs");
    }
  }
  if (!data.pinned_server_spki_sha256.empty() &&
      !is_valid_hex_string(data.pinned_server_spki_sha256, 64U)) {
    return set_err(error_out, "vault pinned_server_spki_sha256 must be 64 valid hex chars");
  }
  for (const auto& pin : data.pinned_server_spki_sha256s) {
    if (!is_valid_hex_string(pin, 64U)) {
      return set_err(error_out, "vault pinned_server_spki_sha256s entries must be 64 valid hex chars");
    }
  }
  if (data.pinned_audit_policy.has_value()) {
    const auto& pol = *data.pinned_audit_policy;
    const bool valid_mode =
        (pol.mode == "single" || pol.mode == "any_of_n" || pol.mode == "all_of_n");
    if (!valid_mode || pol.auditors.empty() || (pol.mode == "single" && pol.auditors.size() != 1U)) {
      return set_err(error_out, "vault pinned_audit_policy has invalid mode or auditor list");
    }
    for (const auto& aud : pol.auditors) {
      if (aud.auditor_id.empty()) {
        return set_err(error_out, "vault pinned_audit_policy auditor_id cannot be empty");
      }
    }
  }
  for (const auto& ckpt : data.pinned_merkle_checkpoints) {
    // Structural Track B isolation: reject any non-Track-A chat identifier (especially s_*).
    if (!PrefixedUuidV7::parse_expecting(ckpt.chat_id, EntityPrefix::ChatA).has_value()) {
      return set_err(error_out,
                     "vault pinned_merkle_checkpoints must contain only valid c_<uuidv7> IDs");
    }
  }
  for (const auto& gpg : data.pinned_gpg_keys) {
    if (!PrefixedUuidV7::parse_expecting(gpg.user_id, EntityPrefix::User).has_value() ||
        !is_valid_gpg_fingerprint_hex(gpg.fingerprint)) {
      return set_err(error_out,
                     "vault pinned_gpg_keys must carry valid u_<uuidv7> and 40/64-hex fingerprint");
    }
  }
  for (const auto& dev : data.trusted_peer_devices) {
    if (!PrefixedUuidV7::parse_expecting(dev.user_id, EntityPrefix::User).has_value() ||
        !PrefixedUuidV7::parse_expecting(dev.device_id, EntityPrefix::Device).has_value()) {
      return set_err(error_out,
                     "vault trusted_peer_devices must carry valid u_<uuidv7> and d_<uuidv7> IDs");
    }
  }
  return true;
}

std::optional<std::vector<uint8_t>> EncryptedLocalVault::seal_bytes(
    std::string_view passphrase,
    const LocalVaultData& data,
    std::string* error_out) {
  if (passphrase.empty()) {
    set_err(error_out, "vault passphrase cannot be empty");
    return std::nullopt;
  }
  if (!validate(data, error_out)) {
    return std::nullopt;
  }
  if (sodium_init() < 0) {
    set_err(error_out, "libsodium initialization failed");
    return std::nullopt;
  }

  // Generate a fresh per-save 16-byte Argon2id salt and 24-byte XChaCha20 nonce,
  // seal the serialized payload, and immediately scrub the temporary plaintext buffer.
  std::array<uint8_t, kSaltBytes> salt{};
  randombytes_buf(salt.data(), salt.size());
  const auto key = derive_vault_key(passphrase, salt);
  if (!key.has_value()) {
    set_err(error_out, "Argon2id vault key derivation failed");
    return std::nullopt;
  }

  const auto nonce = XChaCha20Poly1305Cipher::generate_nonce();
  auto plaintext = serialize_plaintext(data);
  const auto aad = build_aad(salt);
  const auto ciphertext = XChaCha20Poly1305Cipher::encrypt(key->span(), nonce, plaintext, aad);
  // Zeroize serialized private keys/epoch keys before returning or handling errors.
  if (!plaintext.empty()) {
    sodium_memzero(plaintext.data(), plaintext.size());
  }
  if (!ciphertext.has_value()) {
    set_err(error_out, "XChaCha20-Poly1305 vault encryption failed");
    return std::nullopt;
  }

  std::vector<uint8_t> out;
  out.reserve(kHeaderBytes + ciphertext->size());
  out.insert(out.end(), kMagic.begin(), kMagic.end());
  out.push_back(kFormatVersion);
  out.insert(out.end(), salt.begin(), salt.end());
  out.insert(out.end(), nonce.begin(), nonce.end());
  out.insert(out.end(), ciphertext->begin(), ciphertext->end());
  return out;
}

std::optional<LocalVaultData> EncryptedLocalVault::open_bytes(
    std::string_view passphrase,
    std::span<const uint8_t> vault_bytes,
    std::string* error_out) {
  if (passphrase.empty()) {
    set_err(error_out, "vault passphrase cannot be empty");
    return std::nullopt;
  }
  if (vault_bytes.size() < kHeaderBytes + XChaCha20Poly1305Cipher::kTagBytes) {
    set_err(error_out, "vault envelope too short");
    return std::nullopt;
  }
  if (!std::equal(kMagic.begin(), kMagic.end(), vault_bytes.begin())) {
    set_err(error_out, "invalid vault magic header (expected TKV1)");
    return std::nullopt;
  }
  if (vault_bytes[4] != kFormatVersion) {
    set_err(error_out, "unsupported vault format version");
    return std::nullopt;
  }

  const auto salt = vault_bytes.subspan(5U, kSaltBytes);
  const auto nonce = vault_bytes.subspan(5U + kSaltBytes, kNonceBytes);
  const auto ciphertext = vault_bytes.subspan(kHeaderBytes);

  const auto key = derive_vault_key(passphrase, salt);
  if (!key.has_value()) {
    set_err(error_out, "Argon2id vault key derivation failed");
    return std::nullopt;
  }

  const auto aad = build_aad(salt);
  const auto plaintext = XChaCha20Poly1305Cipher::decrypt(key->span(), nonce, ciphertext, aad);
  if (!plaintext.has_value()) {
    set_err(error_out, "vault decryption failed (wrong passphrase or tampered data)");
    return std::nullopt;
  }

  return deserialize_plaintext_bytes(plaintext->span(), error_out);
}

std::optional<LocalVaultData> EncryptedLocalVault::deserialize_plaintext_bytes(
    std::span<const uint8_t> plaintext,
    std::string* error_out) {
  auto parsed = deserialize_plaintext(plaintext);
  if (!parsed.has_value()) {
    set_err(error_out, "corrupted vault plaintext payload");
    return std::nullopt;
  }
  if (!validate(*parsed, error_out)) {
    return std::nullopt;
  }
  return parsed;
}

bool EncryptedLocalVault::save_to_file(const std::filesystem::path& path,
                                       std::string_view passphrase,
                                       const LocalVaultData& data,
                                       std::string* error_out) {
  const auto sealed = seal_bytes(passphrase, data, error_out);
  if (!sealed.has_value()) {
    return false;
  }

  std::error_code ec;
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path(), ec);
  }
  static std::atomic<uint64_t> g_vault_tmp_seq{0};
  auto tmp_path = path;
#if !defined(_WIN32)
  tmp_path += ".tmp." + std::to_string(static_cast<unsigned long long>(::getpid())) + "." +
              std::to_string(g_vault_tmp_seq.fetch_add(1, std::memory_order_relaxed));

  // Atomically create the staging file with 0600 permissions to avoid any umask/chmod race window.
  const int fd = ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) {
    return set_err(error_out, "failed to open temporary vault file for writing");
  }
  size_t offset = 0;
  while (offset < sealed->size()) {
    const ssize_t written = ::write(fd, sealed->data() + offset, sealed->size() - offset);
    if (written < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      std::filesystem::remove(tmp_path, ec);
      return set_err(error_out, "failed to write encrypted vault bytes");
    }
    offset += static_cast<size_t>(written);
  }
  if (::fsync(fd) != 0 || ::close(fd) != 0) {
    std::filesystem::remove(tmp_path, ec);
    return set_err(error_out, "failed to fsync encrypted vault file");
  }
#else
  tmp_path += ".tmp." + std::to_string(g_vault_tmp_seq.fetch_add(1, std::memory_order_relaxed));
  {
    std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
      return set_err(error_out, "failed to open temporary vault file for writing");
    }
    ofs.write(reinterpret_cast<const char*>(sealed->data()),
              static_cast<std::streamsize>(sealed->size()));
    ofs.flush();
    if (!ofs.good()) {
      std::filesystem::remove(tmp_path, ec);
      return set_err(error_out, "failed to write encrypted vault bytes");
    }
  }
#endif

  // Persist atomically: stage into a unique sibling temp file, fsync data + metadata,
  // rename over the destination, and fsync the parent directory on POSIX so power loss
  // cannot corrupt the previously valid vault file.
  std::filesystem::rename(tmp_path, path, ec);
  if (ec) {
    std::filesystem::remove(tmp_path, ec);
    return set_err(error_out, "failed to atomically replace vault file");
  }
#if !defined(_WIN32)
  // Flush the directory entry so the atomic rename is durable across crash/reboot.
  if (path.has_parent_path()) {
    const int dfd = ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY);
    if (dfd >= 0) {
      (void)::fsync(dfd);
      ::close(dfd);
    }
  }
#endif
  return true;
}

std::optional<LocalVaultData> EncryptedLocalVault::load_from_file(
    const std::filesystem::path& path,
    std::string_view passphrase,
    std::string* error_out) {
  std::ifstream ifs(path, std::ios::binary | std::ios::ate);
  if (!ifs) {
    set_err(error_out, "failed to open vault file for reading");
    return std::nullopt;
  }
  const auto end_pos = ifs.tellg();
  if (end_pos <= 0 || end_pos > static_cast<std::streamoff>(32U * 1024U * 1024U)) {
    set_err(error_out, "vault file size out of safe bounds");
    return std::nullopt;
  }
  ifs.seekg(0, std::ios::beg);
  std::vector<uint8_t> raw(static_cast<size_t>(end_pos));
  ifs.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
  if (!ifs.good()) {
    set_err(error_out, "failed to read vault file");
    return std::nullopt;
  }
  return open_bytes(passphrase, raw, error_out);
}

}  // namespace teleneko::client::storage

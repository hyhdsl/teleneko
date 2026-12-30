/**
 * @file encrypted_local_vault.cpp
 * @brief Implementation of Argon2id + XChaCha20-Poly1305 encrypted local vault persistence.
 */

#include "teleneko/client/storage/encrypted_local_vault.hpp"

#include <sodium.h>

#include <atomic>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <limits>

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

std::vector<uint8_t> build_aad(std::span<const uint8_t> salt) {
  static constexpr std::string_view kPrefix = "teleneko.v1.local_vault|";
  std::vector<uint8_t> aad;
  aad.reserve(kPrefix.size() + salt.size());
  aad.insert(aad.end(), kPrefix.begin(), kPrefix.end());
  aad.insert(aad.end(), salt.begin(), salt.end());
  return aad;
}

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
  return buf;
}

std::optional<LocalVaultData> deserialize_plaintext(std::span<const uint8_t> in) {
  size_t pos = 0;
  LocalVaultData data;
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
  if (pos < in.size()) {
    static constexpr std::array<uint8_t, 4> kExt1Magic = {'E', 'X', 'T', '1'};
    static constexpr std::array<uint8_t, 4> kExt2Magic = {'E', 'X', 'T', '2'};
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
    if (pos < in.size()) {
      if (pos + 4U > in.size() ||
          !std::equal(kExt2Magic.begin(), kExt2Magic.end(),
                      in.begin() + static_cast<std::ptrdiff_t>(pos))) {
        return std::nullopt;
      }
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
  }
  if (pos != in.size()) {
    return std::nullopt;
  }
  return data;
}

}  // namespace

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
  if (!data.pinned_server_spki_sha256.empty()) {
    if (data.pinned_server_spki_sha256.size() != 64U) {
      return set_err(error_out, "vault pinned_server_spki_sha256 must be 64 hex chars");
    }
    for (char c : data.pinned_server_spki_sha256) {
      const bool is_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
      if (!is_hex) {
        return set_err(error_out, "vault pinned_server_spki_sha256 must be valid hex");
      }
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

  auto parsed = deserialize_plaintext(plaintext->span());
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

  std::filesystem::rename(tmp_path, path, ec);
  if (ec) {
    std::filesystem::remove(tmp_path, ec);
    return set_err(error_out, "failed to atomically replace vault file");
  }
#if !defined(_WIN32)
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

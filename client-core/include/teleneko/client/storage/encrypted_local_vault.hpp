/**
 * @file encrypted_local_vault.hpp
 * @brief Argon2id + XChaCha20-Poly1305 encrypted local key/state vault for client-core.
 *
 * Persists device identity keys (`Ed25519` signing seed, `X25519` static secret),
 * server pinning metadata, and Track A (`c_<uuidv7>`) per-chat epoch keys at rest
 * using an authenticated `"TKV1"` binary envelope.
 *
 * @security Structural Track B Isolation Invariant: Track B (`s_<uuidv7>`) session
 *           keys, Double Ratchet states, and messages MUST NEVER be persisted to disk.
 *           `EncryptedLocalVault::validate()` strictly rejects any non-`c_<uuidv7>`
 *           chat identifier.
 */

#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"

namespace teleneko::client::storage {

/**
 * @brief Persisted Track A (`c_<uuidv7>`) epoch key and sync cursor for a single chat.
 */
struct VaultTrackAChatKeyState {
  std::string chat_id;                  ///< Canonical Track A chat ID (`c_<uuidv7>`).
  uint64_t epoch = 1;                   ///< Group key epoch number.
  std::array<uint8_t, 32> epoch_key{};  ///< 256-bit symmetric Track A epoch key.
  uint64_t last_synced_seq = 0;         ///< Highest `chat_seq` synced on this device.
};

/**
 * @brief Persisted unsent message draft for a Track A chat (`c_<uuidv7>`).
 */
struct VaultChatDraft {
  std::string chat_id;     ///< Canonical Track A chat ID (`c_<uuidv7>`).
  std::string draft_text;  ///< Unsent UTF-8 draft text (<= 64 KiB).
};

/**
 * @brief Retained historical Track A epoch key so older messages remain decryptable after rotation.
 */
struct VaultHistoricalEpochKey {
  std::string chat_id;                  ///< Canonical Track A chat ID (`c_<uuidv7>`).
  uint64_t epoch = 1;                   ///< Historical epoch number.
  std::array<uint8_t, 32> epoch_key{};  ///< 256-bit symmetric Track A epoch key.
};

/**
 * @brief Persisted TOFU Ed25519 device signing key pin so MitM protection survives client restarts.
 */
struct VaultPinnedDeviceKey {
  std::string user_id;                         ///< Registered user ID (`u_<uuidv7>`).
  std::string device_id;                       ///< Registered device ID (`d_<uuidv7>`).
  std::array<uint8_t, 32> sign_ed25519_pub{};  ///< Pinned 32-byte Ed25519 signing public key.
};

/**
 * @brief Decrypted client-core local vault state (Track A & device identity ONLY).
 */
struct LocalVaultData {
  std::string server_host;                              ///< Target server hostname or IP.
  uint16_t server_port = 0;                             ///< Target server TLS port.
  std::string user_id;                                  ///< Registered user ID (`u_<uuidv7>`).
  std::string username;                                 ///< Account username.
  std::string device_id;                                ///< Enrolled device ID (`d_<uuidv7>`).
  std::string device_name;                              ///< Human-readable device label.
  std::array<uint8_t, 32> device_sign_ed25519_seed{};   ///< 32-byte Ed25519 device signing seed.
  std::array<uint8_t, 32> device_dh_x25519_secret{};    ///< 32-byte X25519 static device secret.
  std::array<uint8_t, 32> server_checkpoint_ed25519_pub{}; ///< Pinned server Ed25519 checkpoint key.
  std::vector<VaultTrackAChatKeyState> track_a_chats;   ///< Track A chat epoch keys (never Track B).
  std::vector<VaultChatDraft> chat_drafts;              ///< Unsent Track A chat drafts (never Track B).
  std::vector<VaultHistoricalEpochKey> historical_epoch_keys; ///< Prior Track A epoch keys for history.
  std::vector<VaultPinnedDeviceKey> pinned_device_keys; ///< Persisted TOFU Ed25519 device signing keys.
  std::string pinned_server_spki_sha256;                ///< Optional 64-hex pinned server TLS SPKI SHA-256.

  LocalVaultData() = default;
  LocalVaultData(const LocalVaultData&) = default;
  LocalVaultData& operator=(const LocalVaultData&) = default;
  LocalVaultData(LocalVaultData&&) noexcept = default;
  LocalVaultData& operator=(LocalVaultData&&) noexcept = default;

  /// @brief Securely wipes all private key material and Track A epoch keys held in RAM.
  void wipe() noexcept {
    shared::crypto::wipe_memory(device_sign_ed25519_seed.data(), device_sign_ed25519_seed.size());
    shared::crypto::wipe_memory(device_dh_x25519_secret.data(), device_dh_x25519_secret.size());
    for (auto& c : track_a_chats) {
      shared::crypto::wipe_memory(c.epoch_key.data(), c.epoch_key.size());
    }
    for (auto& h : historical_epoch_keys) {
      shared::crypto::wipe_memory(h.epoch_key.data(), h.epoch_key.size());
    }
  }

  /// @brief Automatically zeroizes all sensitive key material on destruction.
  ~LocalVaultData() { wipe(); }
};

/**
 * @brief Encrypts, authenticates, and atomically persists `LocalVaultData` in `"TKV1"` format.
 *
 * Wire/disk envelope layout:
 * - Bytes `0..3`  : ASCII magic `'T','K','V','1'`
 * - Byte  `4`     : Format version (`0x01`)
 * - Bytes `5..20` : 16-byte random Argon2id salt
 * - Bytes `21..44`: 24-byte random XChaCha20-Poly1305 nonce
 * - Bytes `45..`  : `XChaCha20-Poly1305(Argon2id(passphrase, salt), nonce, payload, AAD)`
 */
class EncryptedLocalVault {
 public:
  static constexpr std::array<uint8_t, 4> kMagic = {'T', 'K', 'V', '1'};
  static constexpr uint8_t kFormatVersion = 0x01;
  static constexpr size_t kSaltBytes = 16;
  static constexpr size_t kNonceBytes = 24;
  static constexpr size_t kHeaderBytes = 4 + 1 + kSaltBytes + kNonceBytes;

  /**
   * @brief Validates @p data invariants, including strict Track A (`c_<uuidv7>`) isolation.
   *
   * @param data      Candidate vault data.
   * @param error_out Optional diagnostic error string on failure.
   * @return `true` if valid; `false` otherwise.
   */
  static bool validate(const LocalVaultData& data, std::string* error_out = nullptr) noexcept;

  /**
   * @brief Serializes and encrypts @p data into a `"TKV1"` byte envelope under @p passphrase.
   *
   * @param passphrase Non-empty user passphrase (KDF via Argon2id).
   * @param data       Validated `LocalVaultData` to protect.
   * @param error_out  Optional diagnostic error string on failure.
   * @return Authenticated `"TKV1"` bytes, or `std::nullopt` on error.
   */
  static std::optional<std::vector<uint8_t>> seal_bytes(std::string_view passphrase,
                                                        const LocalVaultData& data,
                                                        std::string* error_out = nullptr);

  /**
   * @brief Authenticates, decrypts, and parses a `"TKV1"` byte envelope under @p passphrase.
   *
   * @param passphrase  User passphrase used during `seal_bytes()`.
   * @param vault_bytes Raw `"TKV1"` envelope bytes.
   * @param error_out   Optional diagnostic error string on failure.
   * @return Decrypted `LocalVaultData`, or `std::nullopt` on wrong passphrase or tampering.
   */
  static std::optional<LocalVaultData> open_bytes(std::string_view passphrase,
                                                  std::span<const uint8_t> vault_bytes,
                                                  std::string* error_out = nullptr);

  /**
   * @brief Atomically writes an encrypted `"TKV1"` vault file with owner-only (`0600`) permissions.
   *
   * @param path       Destination filesystem path.
   * @param passphrase Non-empty user passphrase.
   * @param data       Validated `LocalVaultData` to persist.
   * @param error_out  Optional diagnostic error string on failure.
   * @return `true` on atomic write/rename success; `false` otherwise.
   */
  static bool save_to_file(const std::filesystem::path& path,
                           std::string_view passphrase,
                           const LocalVaultData& data,
                           std::string* error_out = nullptr);

  /**
   * @brief Loads, authenticates, and decrypts a `"TKV1"` vault file from disk.
   *
   * @param path       Source vault filesystem path.
   * @param passphrase User passphrase.
   * @param error_out  Optional diagnostic error string on failure.
   * @return Decrypted `LocalVaultData`, or `std::nullopt` on I/O, auth, or format error.
   */
  static std::optional<LocalVaultData> load_from_file(const std::filesystem::path& path,
                                                      std::string_view passphrase,
                                                      std::string* error_out = nullptr);
};

}  // namespace teleneko::client::storage

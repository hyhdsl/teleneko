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
 *           chat identifier across active chats, drafts, historical epoch keys, and
 *           pinned Merkle checkpoints.
 *
 * Thread safety & zeroization boundary:
 * - `EncryptedLocalVault` static methods are thread-safe (per-call unique temp filenames
 *   via an atomic sequence counter avoid staging collisions across concurrent saves).
 * - `LocalVaultData` is a value type; its destructor and `wipe()` zeroize the Ed25519
 *   signing seed, X25519 static secret, and all Track A current/historical epoch keys.
 *   Note that copies of `LocalVaultData` each own independent secret buffers that wipe on
 *   destruction, so callers should prefer moving `LocalVaultData` where possible.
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
 * @brief Persisted auditor public key entry inside a TOFU-pinned `AuditPolicyConfig` (`DB-1`).
 */
struct VaultPinnedAuditorKey {
  std::string auditor_id;                      ///< Unique auditor label (e.g., `"primary"`, `"party-a"`).
  std::array<uint8_t, 32> tak_x25519_pub{};    ///< 32-byte X25519 offline auditor public key.
};

/**
 * @brief Persisted TOFU-pinned tenant audit policy (`DB-1`, EXT3) to detect silent DBA TAK substitution.
 */
struct VaultPinnedAuditPolicy {
  uint32_t audit_key_version = 1;              ///< Pinned active audit key version.
  std::string mode = "single";                 ///< `"single"|"any_of_n"|"all_of_n"`.
  std::vector<VaultPinnedAuditorKey> auditors; ///< Pinned auditor roster and X25519 public keys.
};

/**
 * @brief Persisted per-chat verified Merkle checkpoint pin (`DB-2`, EXT3) to detect forks/rollbacks.
 */
struct VaultPinnedMerkleCheckpoint {
  std::string chat_id;                           ///< Canonical Track A chat ID (`c_<uuidv7>`).
  uint64_t checkpoint_seq = 0;                   ///< Highest verified checkpoint sequence number.
  uint64_t epoch = 1;                            ///< Chat epoch active at checkpoint creation.
  uint64_t range_start_seq = 0;                  ///< First message seq covered by `merkle_root`.
  uint64_t range_end_seq = 0;                    ///< Last message seq covered by `merkle_root`.
  std::array<uint8_t, 32> prev_checkpoint_hash{};///< Previous checkpoint canonical link digest.
  std::array<uint8_t, 32> merkle_root{};         ///< Verified 32-byte SHA-256 Merkle root.
  std::array<uint8_t, 32> checkpoint_hash{};     ///< Canonical link hash of this checkpoint.
  std::array<uint8_t, 64> server_sig{};          ///< Verified server Ed25519 signature.
  int64_t created_at_ms = 0;                     ///< Checkpoint creation timestamp (UTC ms).
};

/**
 * @brief Persisted peer hosted OpenPGP/GPG fingerprint TOFU pin (`GPG-4`, EXT3).
 */
struct VaultPinnedGpgKey {
  std::string user_id;                         ///< Registered peer user ID (`u_<uuidv7>`).
  std::string fingerprint;                     ///< Uppercase 40-hex or 64-hex OpenPGP fingerprint.
  int64_t pinned_at_ms = 0;                    ///< UTC ms when fingerprint was pinned or confirmed.
};

/**
 * @brief Persisted peer trusted active device entry (`KEY-2`, EXT3) for ghost-device protection.
 */
struct VaultTrustedPeerDevice {
  std::string user_id;                         ///< Registered peer user ID (`u_<uuidv7>`).
  std::string device_id;                       ///< Trusted device ID (`d_<uuidv7>`).
  std::array<uint8_t, 32> sign_ed25519_pub{};  ///< Trusted 32-byte Ed25519 signing public key.
  std::array<uint8_t, 32> dh_x25519_pub{};     ///< Trusted 32-byte X25519 key-agreement public key.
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
  std::string pinned_server_spki_sha256;                ///< Legacy single 64-hex pinned server TLS SPKI SHA-256.
  // EXT3 consolidated security pinning fields (backward-compatible with pre-EXT3 vaults).
  std::optional<VaultPinnedAuditPolicy> pinned_audit_policy;          ///< Pinned tenant AuditPolicyConfig (`DB-1`).
  std::vector<VaultPinnedMerkleCheckpoint> pinned_merkle_checkpoints; ///< Pinned verified Merkle checkpoints (`DB-2`).
  std::vector<VaultPinnedGpgKey> pinned_gpg_keys;                     ///< Pinned peer GPG fingerprints (`GPG-4`).
  std::vector<VaultTrustedPeerDevice> trusted_peer_devices;           ///< Trusted peer active device roster (`KEY-2`).
  std::vector<std::string> pinned_server_spki_sha256s;                ///< Multi-SPKI TLS pin set (`KEY-6`).

  /// @brief Returns the deduplicated union of `pinned_server_spki_sha256` and `pinned_server_spki_sha256s`.
  std::vector<std::string> effective_pinned_spki_sha256s() const;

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
  /// 4-byte ASCII magic identifying a Teleneko Key Vault v1 envelope (`"TKV1"`).
  static constexpr std::array<uint8_t, 4> kMagic = {'T', 'K', 'V', '1'};
  /// Envelope format version byte (`0x01`); payload evolution uses `EXT1`/`EXT2`/`EXT3` trailers.
  static constexpr uint8_t kFormatVersion = 0x01;
  /// Random Argon2id salt length in bytes (`crypto_pwhash_SALTBYTES`).
  static constexpr size_t kSaltBytes = 16;
  /// Random XChaCha20-Poly1305 AEAD nonce length in bytes (192 bits).
  static constexpr size_t kNonceBytes = 24;
  /// Fixed unencrypted envelope prefix size before ciphertext (`4 + 1 + 16 + 24 = 45` bytes).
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
   * @brief Parses and validates decrypted vault plaintext bytes without KDF/AEAD overhead.
   *
   * Used both internally after AEAD decryption and directly by fuzzing harnesses to exercise
   * the binary TLV / EXT1 / EXT2 / EXT3 parser and Track B isolation invariants at high speed.
   */
  static std::optional<LocalVaultData> deserialize_plaintext_bytes(
      std::span<const uint8_t> plaintext,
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

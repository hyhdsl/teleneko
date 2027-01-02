/**
 * @file track_b_double_ratchet.hpp
 * @brief Track B (`s_<uuidv7>`) 1:1 device-bound Double Ratchet and volatile
 *        RAM-only burn-after-read message store.
 *
 * Track B provides ephemeral, zero-persistence end-to-end encrypted messaging
 * strictly bound to a single pair of `(user_id, device_id)` endpoints. No
 * keys, ciphertexts, or plaintexts are ever written to disk, indexed, or
 * exported.
 *
 * Architectural role:
 * - Implements a transactional verify-before-commit Signal-style Double Ratchet
 *   (X25519 DH ratchet + HKDF-SHA256 root/chain KDF + XChaCha20-Poly1305 AEAD).
 * - Binds `burn_after_read_sec` and complete ratchet headers into v2 canonical
 *   AEAD AAD so relays cannot alter expiration TTLs or splice packets.
 * - Maintains a DoS-bounded `MKSKIPPED` cache (max 64 skipped steps per packet,
 *   128 cached keys globally with FIFO zeroizing eviction) for out-of-order UDP/
 *   reordered delivery without unbounded RAM growth.
 *
 * Thread safety & zeroization boundary:
 * - Not internally locked; callers (e.g., `ClientAppEngine`) must hold their
 *   session mutex around every method call.
 * - All secret material (`root_key_`, `send_chain_key_`, `recv_chain_key_`,
 *   `own_dh_.secret_key`, `skipped_keys_`, `volatile_messages_`) is stored in
 *   `SecureByteBuffer` and aggressively wiped by `emergency_shutdown_wipe()`
 *   and the destructor.
 */

#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"

namespace teleneko::client::crypto {

/**
 * @brief Wire-level encrypted packet produced by a Track B Double Ratchet step.
 */
struct TrackBRatchetPacket {
  std::string session_id;            ///< Canonical Track B session ID (`s_<uuidv7>`).
  std::array<uint8_t, 32> dh_pub{};  ///< Sender's current ephemeral X25519 public key.
  uint32_t prev_chain_len = 0;       ///< Number of messages sent on sender's previous DH chain (`PN`).
  uint32_t msg_num = 0;              ///< Message sequence number within the sender's current DH chain (`N`).
  std::array<uint8_t, 24> nonce{};   ///< 192-bit XChaCha20-Poly1305 AEAD nonce.
  std::vector<uint8_t> ciphertext;   ///< AEAD ciphertext with appended 16-byte Poly1305 tag.
  uint32_t burn_after_read_sec = 30; ///< TTL (in seconds) after decryption (authenticated in AEAD AAD).
};

/**
 * @brief In-memory volatile plaintext entry held until read-once or expiration.
 */
struct EphemeralBurnMessage {
  uint64_t volatile_id = 0;                     ///< Session-local handle returned to the caller.
  shared::crypto::SecureByteBuffer plaintext;   ///< Zeroized-on-destruction decrypted plaintext.
  int64_t expires_at_ms = 0;                    ///< Monotonic/epoch deadline in milliseconds.
  bool burned = false;                          ///< Guard flag marking single-read consumption.
};

/**
 * @brief Track B (`s_<uuidv7>`) strict 1:1 device-bound Double Ratchet and
 *        volatile burn-after-read store.
 *
 * Security invariants:
 * - Strictly bound to `(session_id, own_user_id, own_device_id, peer_user_id, peer_device_id)`
 *   via canonicalized AEAD associated data (AAD).
 * - Never writes plaintext, keys, or history to disk; excluded from local search/export.
 * - All secret keys and volatile messages are wiped via `sodium_memzero`/`OPENSSL_cleanse`
 *   on burn-after-read, expiry, destruction, or server `TrackBShutdownWipe` broadcast.
 */
class TrackBDoubleRatchetSession {
 public:
  /**
   * @brief Creates the initiator side of a Track B Double Ratchet session.
   *
   * Validates all prefixed UUIDv7 identifiers, generates a fresh ephemeral
   * X25519 keypair, and runs the initial DH root-KDF step against the peer's
   * initial public key to derive the first sending chain key.
   *
   * @param session_id Prefixed Track B session ID (`s_<uuidv7>`).
   * @param own_user_id Local user ID (`u_<uuidv7>`).
   * @param own_device_id Local device ID (`d_<uuidv7>`).
   * @param peer_user_id Remote user ID (`u_<uuidv7>`).
   * @param peer_device_id Remote device ID (`d_<uuidv7>`).
   * @param shared_root_key 32-byte initial root key established by key agreement.
   * @param peer_initial_dh_pub Peer's initial 32-byte X25519 ratchet public key.
   * @return Initialized session, or `std::nullopt` if ID validation or KDF fails.
   */
  static std::optional<TrackBDoubleRatchetSession> create_initiator(
      std::string session_id,
      std::string own_user_id,
      std::string own_device_id,
      std::string peer_user_id,
      std::string peer_device_id,
      shared::crypto::SecureByteBuffer shared_root_key,
      const std::array<uint8_t, 32>& peer_initial_dh_pub);

  /**
   * @brief Creates the responder side of a Track B Double Ratchet session.
   *
   * Stores the responder's initial X25519 keypair; the first DH ratchet step
   * occurs upon receiving the initiator's first packet.
   *
   * @param session_id Prefixed Track B session ID (`s_<uuidv7>`).
   * @param own_user_id Local user ID (`u_<uuidv7>`).
   * @param own_device_id Local device ID (`d_<uuidv7>`).
   * @param peer_user_id Remote user ID (`u_<uuidv7>`).
   * @param peer_device_id Remote device ID (`d_<uuidv7>`).
   * @param shared_root_key 32-byte initial root key established by key agreement.
   * @param own_initial_dh_kp Responder's initial X25519 ratchet keypair.
   * @return Initialized session, or `std::nullopt` if ID validation or key size fails.
   */
  static std::optional<TrackBDoubleRatchetSession> create_responder(
      std::string session_id,
      std::string own_user_id,
      std::string own_device_id,
      std::string peer_user_id,
      std::string peer_device_id,
      shared::crypto::SecureByteBuffer shared_root_key,
      shared::crypto::X25519KeyPair own_initial_dh_kp);

  /** @brief Destructor; triggers emergency_shutdown_wipe() to zeroize all key material. */
  ~TrackBDoubleRatchetSession();

  TrackBDoubleRatchetSession(const TrackBDoubleRatchetSession&) = delete;
  TrackBDoubleRatchetSession& operator=(const TrackBDoubleRatchetSession&) = delete;
  TrackBDoubleRatchetSession(TrackBDoubleRatchetSession&&) noexcept = default;
  TrackBDoubleRatchetSession& operator=(TrackBDoubleRatchetSession&&) noexcept = default;

  /**
   * @brief Encrypts a plaintext payload using the next sending chain key.
   *
   * Advances the symmetric sending chain, generates a fresh 24-byte random
   * nonce, binds session/endpoint/sequence metadata via AAD, and encrypts with
   * XChaCha20-Poly1305.
   *
   * @param plaintext Raw message bytes to encrypt.
   * @param burn_after_read_sec Requested burn-after-read TTL in seconds.
   * @return Wire-ready TrackBRatchetPacket, or `std::nullopt` if wiped or uninitialized.
   */
  std::optional<TrackBRatchetPacket> encrypt_message(std::span<const uint8_t> plaintext,
                                                     uint32_t burn_after_read_sec = 30);

  /**
   * @brief Decrypts an incoming packet and stores its plaintext in the volatile RAM buffer.
   *
   * Performs a DH ratchet step if `packet.dh_pub` differs from the last known
   * peer public key, advances the receiving chain (up to a bounded skip window
   * of 64 messages to mitigate DoS), authenticates and decrypts the ciphertext,
   * and records an expiration deadline.
   *
   * @param packet Incoming Track B ratchet packet.
   * @param now_ms Current timestamp in milliseconds used to compute `expires_at_ms`.
   * @return Session-local `volatile_id` for read_and_burn(), or `std::nullopt` on failure.
   */
  std::optional<uint64_t> decrypt_into_volatile_buffer(const TrackBRatchetPacket& packet,
                                                       int64_t now_ms);

  /**
   * @brief Reads a volatile message once and immediately removes it (burn-after-read).
   *
   * Sweeps expired messages first so expired plaintexts can never be read.
   *
   * @param volatile_id Handle previously returned by decrypt_into_volatile_buffer().
   * @param now_ms Current timestamp in milliseconds.
   * @return Owned SecureByteBuffer containing the plaintext, or `std::nullopt` if
   *         not found, already burned, or expired.
   */
  std::optional<shared::crypto::SecureByteBuffer> read_and_burn(uint64_t volatile_id,
                                                                int64_t now_ms);

  /**
   * @brief Sweeps and securely zeroes all expired or burned volatile messages.
   * @param now_ms Current timestamp in milliseconds.
   * @return Number of volatile messages wiped and removed.
   */
  size_t sweep_expired_messages(int64_t now_ms) noexcept;

  /**
   * @brief Performs an immediate emergency wipe of all keys and volatile plaintexts.
   *
   * Triggered by a server `TrackBShutdownWipe` broadcast, session teardown, or
   * destructor execution. Marks the session permanently wiped.
   */
  void emergency_shutdown_wipe() noexcept;

  /** @brief Returns `true` if emergency_shutdown_wipe() has been invoked. */
  bool is_wiped() const noexcept { return wiped_; }
  /** @brief Returns the number of unread volatile messages currently held in RAM. */
  size_t volatile_message_count() const noexcept { return volatile_messages_.size(); }
  /** @brief Returns the number of cached skipped message keys (`MKSKIPPED`) currently held in RAM. */
  size_t skipped_key_count() const noexcept { return skipped_keys_.size(); }

 private:
  /// Upper bound on skipped chain steps allowed within a single inbound packet (DoS guard).
  static constexpr uint32_t kMaxSkipPerPacket = 64;
  /// Global RAM cap on cached out-of-order message keys (`MKSKIPPED`), evicted FIFO with wipe.
  static constexpr size_t kMaxSkippedMessageKeys = 128;

  /**
   * @brief Composite lookup key `(peer_dh_pub, msg_num)` indexing the `MKSKIPPED` cache.
   */
  struct SkippedKeyId {
    std::array<uint8_t, 32> dh_pub{};  ///< Peer ephemeral X25519 public key for that chain.
    uint32_t msg_num = 0;              ///< Message sequence number within that DH chain.
    /** @brief Strict weak ordering for deterministic `std::map` lookup. */
    bool operator<(const SkippedKeyId& o) const noexcept {
      if (dh_pub != o.dh_pub) return dh_pub < o.dh_pub;
      return msg_num < o.msg_num;
    }
  };

  TrackBDoubleRatchetSession() = default;

  /**
   * @brief Builds deterministic AEAD associated data bound to session, sorted
   *        device endpoints, ratchet header (`dh_pub`, `prev_chain_len`, `msg_num`),
   *        and `burn_after_read_sec` TTL.
   */
  std::vector<uint8_t> build_aad(const std::array<uint8_t, 32>& dh_pub,
                                 uint32_t prev_chain_len,
                                 uint32_t msg_num,
                                 uint32_t burn_after_read_sec) const;

  std::string session_id_;      ///< Prefixed Track B session ID (`s_<uuidv7>`).
  std::string own_user_id_;     ///< Local user ID (`u_<uuidv7>`).
  std::string own_device_id_;   ///< Local device ID (`d_<uuidv7>`).
  std::string peer_user_id_;    ///< Remote user ID (`u_<uuidv7>`).
  std::string peer_device_id_;  ///< Remote device ID (`d_<uuidv7>`).

  shared::crypto::SecureByteBuffer root_key_;        ///< 32-byte Double Ratchet root key.
  shared::crypto::SecureByteBuffer send_chain_key_;  ///< 32-byte symmetric sending chain key.
  shared::crypto::SecureByteBuffer recv_chain_key_;  ///< 32-byte symmetric receiving chain key.
  shared::crypto::X25519KeyPair own_dh_;             ///< Local ephemeral X25519 ratchet keypair.
  std::array<uint8_t, 32> peer_dh_pub_{};            ///< Most recently observed peer X25519 public key.
  bool has_peer_dh_ = false;                         ///< Whether `peer_dh_pub_` has been initialized.
  uint32_t prev_send_chain_len_ = 0;                 ///< Outgoing message count on prior DH chain (`PN`).
  uint32_t send_msg_num_ = 0;                        ///< Outgoing message counter in current DH epoch (`Ns`).
  uint32_t recv_msg_num_ = 0;                        ///< Next expected incoming message counter (`Nr`).
  std::map<SkippedKeyId, shared::crypto::SecureByteBuffer> skipped_keys_; ///< Bounded `MKSKIPPED` cache.
  std::deque<SkippedKeyId> skipped_key_order_;       ///< FIFO eviction order for `skipped_keys_`.

  uint64_t next_volatile_id_ = 1;                    ///< Monotonic handle allocator for volatile messages.
  std::vector<EphemeralBurnMessage> volatile_messages_;  ///< RAM-only unread burn-after-read messages.
  bool wiped_ = false;                               ///< Latched flag once emergency wipe has occurred.
};

}  // namespace teleneko::client::crypto

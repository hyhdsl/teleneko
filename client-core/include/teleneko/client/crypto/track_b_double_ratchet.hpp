#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"

namespace teleneko::client::crypto {

struct TrackBRatchetPacket {
  std::string session_id;  // s_<uuidv7>
  std::array<uint8_t, 32> dh_pub{};
  uint32_t msg_num = 0;
  std::array<uint8_t, 24> nonce{};
  std::vector<uint8_t> ciphertext;
  uint32_t burn_after_read_sec = 30;
};

struct EphemeralBurnMessage {
  uint64_t volatile_id = 0;
  shared::crypto::SecureByteBuffer plaintext;
  int64_t expires_at_ms = 0;
  bool burned = false;
};

// Track B (s_<uuidv7>) strict 1:1 device-bound Double Ratchet & volatile burn-after-read store.
// Security invariants:
//   - Strictly bound to (session_id, own_user_id, own_device_id, peer_user_id, peer_device_id).
//   - Never writes plaintext, keys, or history to disk; excluded from local search/export.
//   - All secret keys and volatile messages are wiped via sodium_memzero/OPENSSL_cleanse on
//     burn-after-read, expiry, destruction, or server ShutdownWipe broadcast.
class TrackBDoubleRatchetSession {
 public:
  static std::optional<TrackBDoubleRatchetSession> create_initiator(
      std::string session_id,
      std::string own_user_id,
      std::string own_device_id,
      std::string peer_user_id,
      std::string peer_device_id,
      shared::crypto::SecureByteBuffer shared_root_key,
      const std::array<uint8_t, 32>& peer_initial_dh_pub);

  static std::optional<TrackBDoubleRatchetSession> create_responder(
      std::string session_id,
      std::string own_user_id,
      std::string own_device_id,
      std::string peer_user_id,
      std::string peer_device_id,
      shared::crypto::SecureByteBuffer shared_root_key,
      shared::crypto::X25519KeyPair own_initial_dh_kp);

  ~TrackBDoubleRatchetSession();

  TrackBDoubleRatchetSession(const TrackBDoubleRatchetSession&) = delete;
  TrackBDoubleRatchetSession& operator=(const TrackBDoubleRatchetSession&) = delete;
  TrackBDoubleRatchetSession(TrackBDoubleRatchetSession&&) noexcept = default;
  TrackBDoubleRatchetSession& operator=(TrackBDoubleRatchetSession&&) noexcept = default;

  std::optional<TrackBRatchetPacket> encrypt_message(std::span<const uint8_t> plaintext,
                                                     uint32_t burn_after_read_sec = 30);

  // Decrypts packet and stores plaintext in volatile RAM-only burn buffer.
  // Returns volatile_id for reading/burning.
  std::optional<uint64_t> decrypt_into_volatile_buffer(const TrackBRatchetPacket& packet,
                                                       int64_t now_ms);

  // Reads a volatile message once and immediately wipes & destroys it (burn-after-read).
  std::optional<shared::crypto::SecureByteBuffer> read_and_burn(uint64_t volatile_id,
                                                                int64_t now_ms);

  // Sweeps and zeroes all expired volatile messages.
  size_t sweep_expired_messages(int64_t now_ms) noexcept;

  // Immediate emergency wipe triggered by server TrackBShutdownWipe broadcast.
  void emergency_shutdown_wipe() noexcept;

  bool is_wiped() const noexcept { return wiped_; }
  size_t volatile_message_count() const noexcept { return volatile_messages_.size(); }

 private:
  TrackBDoubleRatchetSession() = default;

  bool perform_dh_ratchet_step(const std::array<uint8_t, 32>& new_peer_pub);
  std::vector<uint8_t> build_aad(uint32_t msg_num) const;

  std::string session_id_;
  std::string own_user_id_;
  std::string own_device_id_;
  std::string peer_user_id_;
  std::string peer_device_id_;

  shared::crypto::SecureByteBuffer root_key_;
  shared::crypto::SecureByteBuffer send_chain_key_;
  shared::crypto::SecureByteBuffer recv_chain_key_;
  shared::crypto::X25519KeyPair own_dh_;
  std::array<uint8_t, 32> peer_dh_pub_{};
  bool has_peer_dh_ = false;
  uint32_t send_msg_num_ = 0;
  uint32_t recv_msg_num_ = 0;

  uint64_t next_volatile_id_ = 1;
  std::vector<EphemeralBurnMessage> volatile_messages_;
  bool wiped_ = false;
};

}  // namespace teleneko::client::crypto

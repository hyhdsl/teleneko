/**
 * @file track_b_double_ratchet.cpp
 * @brief Implementation of Track B 1:1 transactional verify-before-commit Double
 *        Ratchet key evolution, v2 AAD-bound AEAD encryption/decryption,
 *        bounded `MKSKIPPED` out-of-order caching, and RAM-only burn-after-read
 *        storage with `emergency_shutdown_wipe()`.
 */

#include "teleneko/client/crypto/track_b_double_ratchet.hpp"

#include <algorithm>

#include "teleneko/shared/crypto/aead_cipher.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::client::crypto {

using shared::crypto::SecureByteBuffer;
using shared::crypto::X25519KeyPair;
using shared::crypto::XChaCha20Poly1305Cipher;
using shared::crypto::hkdf_sha256;
using shared::crypto::x25519_shared_secret;
using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;

namespace {

/**
 * @brief Verifies that all Track B session and endpoint identifiers carry the
 *        exact expected PrefixedUuidV7 entity prefixes (`s_`, `u_`, `d_`).
 */
bool validate_track_b_ids(std::string_view session_id,
                          std::string_view u1,
                          std::string_view d1,
                          std::string_view u2,
                          std::string_view d2) {
  return PrefixedUuidV7::parse_expecting(session_id, EntityPrefix::SecretB).has_value() &&
         PrefixedUuidV7::parse_expecting(u1, EntityPrefix::User).has_value() &&
         PrefixedUuidV7::parse_expecting(d1, EntityPrefix::Device).has_value() &&
         PrefixedUuidV7::parse_expecting(u2, EntityPrefix::User).has_value() &&
         PrefixedUuidV7::parse_expecting(d2, EntityPrefix::Device).has_value();
}

/**
 * @brief Root-KDF ratchet step: mixes an X25519 DH shared secret with the
 *        current root key via HKDF-SHA256, binding session_id and lexicographically
 *        sorted DH public keys into canonical `info` for contributory key agreement.
 */
std::optional<std::pair<SecureByteBuffer, SecureByteBuffer>> kdf_root_step(
    std::string_view session_id,
    const std::array<uint8_t, 32>& dh_pub_a,
    const std::array<uint8_t, 32>& dh_pub_b,
    std::span<const uint8_t> root_key,
    std::span<const uint8_t> dh_secret) {
  // Root-KDF uses lexicographically sorted DH public keys so both initiator and
  // responder compute identical canonical `info` regardless of who initiated the step.
  const bool a_less = std::lexicographical_compare(
      dh_pub_a.begin(), dh_pub_a.end(), dh_pub_b.begin(), dh_pub_b.end());
  shared::protocol::CanonicalSerializer info("teleneko.v2.ratchet.root");
  info.write_string(session_id);
  info.write_fixed_bytes(a_less ? dh_pub_a : dh_pub_b);
  info.write_fixed_bytes(a_less ? dh_pub_b : dh_pub_a);
  // Split the 64-byte HKDF output into [0..31] next root key and [32..63] next chain key.
  auto derived = hkdf_sha256(dh_secret, root_key, info.span(), 64);
  if (!derived.has_value() || derived->size() != 64) {
    return std::nullopt;
  }
  SecureByteBuffer new_rk(derived->span().subspan(0, 32));
  SecureByteBuffer new_ck(derived->span().subspan(32, 32));
  return std::make_pair(std::move(new_rk), std::move(new_ck));
}

/**
 * @brief Symmetric chain-KDF step: derives a one-time 32-byte message key and
 *        the successor 32-byte chain key using domain-separated HKDF labels.
 */
std::optional<std::pair<SecureByteBuffer, SecureByteBuffer>> kdf_chain_step(
    std::span<const uint8_t> chain_key) {
  static constexpr std::array<uint8_t, 4> kSalt = {'t','n','k','b'};
  static constexpr std::array<uint8_t, 3> kMsg = {'m','s','g'};
  static constexpr std::array<uint8_t, 3> kChk = {'c','h','k'};
  auto mk = hkdf_sha256(chain_key, kSalt, kMsg, 32);
  auto ck = hkdf_sha256(chain_key, kSalt, kChk, 32);
  if (!mk.has_value() || !ck.has_value()) {
    return std::nullopt;
  }
  return std::make_pair(std::move(*mk), std::move(*ck));
}

}  // namespace

std::optional<TrackBDoubleRatchetSession> TrackBDoubleRatchetSession::create_initiator(
    std::string session_id,
    std::string own_user_id,
    std::string own_device_id,
    std::string peer_user_id,
    std::string peer_device_id,
    SecureByteBuffer shared_root_key,
    const std::array<uint8_t, 32>& peer_initial_dh_pub) {
  if (!validate_track_b_ids(session_id, own_user_id, own_device_id, peer_user_id, peer_device_id) ||
      shared_root_key.size() != 32) {
    return std::nullopt;
  }

  TrackBDoubleRatchetSession s;
  s.session_id_ = std::move(session_id);
  s.own_user_id_ = std::move(own_user_id);
  s.own_device_id_ = std::move(own_device_id);
  s.peer_user_id_ = std::move(peer_user_id);
  s.peer_device_id_ = std::move(peer_device_id);
  s.root_key_ = std::move(shared_root_key);
  s.own_dh_ = X25519KeyPair::generate();
  s.peer_dh_pub_ = peer_initial_dh_pub;
  s.has_peer_dh_ = true;

  // Initiator immediately performs its first DH step against the responder's
  // initial public key so it can start encrypting right away.
  auto dh = x25519_shared_secret(s.own_dh_.secret_key, s.peer_dh_pub_);
  if (!dh.has_value()) return std::nullopt;
  auto step = kdf_root_step(s.session_id_, s.own_dh_.public_key, s.peer_dh_pub_,
                            s.root_key_.span(), dh->span());
  if (!step.has_value()) return std::nullopt;
  s.root_key_ = std::move(step->first);
  s.send_chain_key_ = std::move(step->second);
  return s;
}

std::optional<TrackBDoubleRatchetSession> TrackBDoubleRatchetSession::create_responder(
    std::string session_id,
    std::string own_user_id,
    std::string own_device_id,
    std::string peer_user_id,
    std::string peer_device_id,
    SecureByteBuffer shared_root_key,
    X25519KeyPair own_initial_dh_kp) {
  if (!validate_track_b_ids(session_id, own_user_id, own_device_id, peer_user_id, peer_device_id) ||
      shared_root_key.size() != 32) {
    return std::nullopt;
  }

  TrackBDoubleRatchetSession s;
  s.session_id_ = std::move(session_id);
  s.own_user_id_ = std::move(own_user_id);
  s.own_device_id_ = std::move(own_device_id);
  s.peer_user_id_ = std::move(peer_user_id);
  s.peer_device_id_ = std::move(peer_device_id);
  s.root_key_ = std::move(shared_root_key);
  s.own_dh_ = std::move(own_initial_dh_kp);
  s.has_peer_dh_ = false;
  return s;
}

TrackBDoubleRatchetSession::~TrackBDoubleRatchetSession() { emergency_shutdown_wipe(); }

std::vector<uint8_t> TrackBDoubleRatchetSession::build_aad(
    const std::array<uint8_t, 32>& dh_pub,
    uint32_t prev_chain_len,
    uint32_t msg_num,
    uint32_t burn_after_read_sec) const {
  // Bind AAD to session_id, sorted device endpoints, complete ratchet header, and burn TTL
  // so an attacker/relay cannot tamper with dh_pub, prev_chain_len, msg_num, or burn_after_read_sec.
  shared::protocol::CanonicalSerializer ser("teleneko.v2.track_b.aad");
  ser.write_string(session_id_);
  ser.write_sorted_string_list({own_user_id_ + ":" + own_device_id_,
                                peer_user_id_ + ":" + peer_device_id_});
  ser.write_fixed_bytes(dh_pub);
  ser.write_u32(prev_chain_len);
  ser.write_u32(msg_num);
  ser.write_u32(burn_after_read_sec);
  return ser.bytes();
}

std::optional<TrackBRatchetPacket> TrackBDoubleRatchetSession::encrypt_message(
    std::span<const uint8_t> plaintext,
    uint32_t burn_after_read_sec) {
  if (wiped_ || send_chain_key_.size() != 32) {
    return std::nullopt;
  }

  // Advance the symmetric sending chain to derive a single-use message key.
  auto step = kdf_chain_step(send_chain_key_.span());
  if (!step.has_value()) return std::nullopt;
  SecureByteBuffer msg_key = std::move(step->first);
  send_chain_key_ = std::move(step->second);

  // Encrypt with a fresh random 192-bit nonce and full authenticated header + burn TTL AAD.
  const uint32_t num = send_msg_num_++;
  const auto nonce = XChaCha20Poly1305Cipher::generate_nonce();
  const auto aad = build_aad(own_dh_.public_key, prev_send_chain_len_, num, burn_after_read_sec);
  auto ct = XChaCha20Poly1305Cipher::encrypt(msg_key.span(), nonce, plaintext, aad);
  if (!ct.has_value()) return std::nullopt;

  TrackBRatchetPacket pkt;
  pkt.session_id = session_id_;
  pkt.dh_pub = own_dh_.public_key;
  pkt.prev_chain_len = prev_send_chain_len_;
  pkt.msg_num = num;
  pkt.nonce = nonce;
  pkt.ciphertext = std::move(*ct);
  pkt.burn_after_read_sec = burn_after_read_sec;
  return pkt;
}

std::optional<uint64_t> TrackBDoubleRatchetSession::decrypt_into_volatile_buffer(
    const TrackBRatchetPacket& packet,
    int64_t now_ms) {
  // Reject packets after emergency wipe or from mismatched sessions.
  if (wiped_ || packet.session_id != session_id_) {
    return std::nullopt;
  }

  const auto aad =
      build_aad(packet.dh_pub, packet.prev_chain_len, packet.msg_num, packet.burn_after_read_sec);

  // Fast path: check bounded MKSKIPPED cache for an out-of-order delayed packet
  // (from either the current DH chain or a previous DH chain).
  const SkippedKeyId lookup_id{packet.dh_pub, packet.msg_num};
  if (auto sit = skipped_keys_.find(lookup_id); sit != skipped_keys_.end()) {
    auto pt = XChaCha20Poly1305Cipher::decrypt(sit->second.span(), packet.nonce, packet.ciphertext, aad);
    if (!pt.has_value()) {
      return std::nullopt;
    }
    // Single-use skipped key authenticated: wipe and erase immediately to prevent replay.
    sit->second.wipe();
    skipped_keys_.erase(sit);
    const uint64_t vid = next_volatile_id_++;
    EphemeralBurnMessage msg;
    msg.volatile_id = vid;
    msg.plaintext = std::move(*pt);
    msg.expires_at_ms = now_ms + static_cast<int64_t>(packet.burn_after_read_sec) * 1000LL;
    volatile_messages_.push_back(std::move(msg));
    return vid;
  }

  // Transactional verification: derive candidate receiving keys and candidate skipped keys
  // into temporary buffers first and authenticate the AEAD tag BEFORE mutating ratchet state.
  // This prevents forged or corrupted packets from desynchronizing the session or polluting MKSKIPPED.
  const bool dh_changed = (!has_peer_dh_ || packet.dh_pub != peer_dh_pub_);
  SecureByteBuffer candidate_root;
  SecureByteBuffer candidate_recv_ck;
  uint32_t candidate_recv_num = 0;
  std::vector<std::pair<SkippedKeyId, SecureByteBuffer>> candidate_skipped;

  if (dh_changed) {
    // Before switching to the peer's new DH chain, stash any unreceived message keys from the
    // previous receiving chain up to packet.prev_chain_len (bounded by kMaxSkipPerPacket).
    if (has_peer_dh_ && recv_chain_key_.size() == 32 && packet.prev_chain_len > recv_msg_num_) {
      if (packet.prev_chain_len - recv_msg_num_ > kMaxSkipPerPacket) {
        return std::nullopt;
      }
      SecureByteBuffer prev_ck(recv_chain_key_.span());
      for (uint32_t n = recv_msg_num_; n < packet.prev_chain_len; ++n) {
        auto step = kdf_chain_step(prev_ck.span());
        if (!step.has_value()) return std::nullopt;
        candidate_skipped.emplace_back(SkippedKeyId{peer_dh_pub_, n}, std::move(step->first));
        prev_ck = std::move(step->second);
      }
    }

    auto dh_recv = x25519_shared_secret(own_dh_.secret_key, packet.dh_pub);
    if (!dh_recv.has_value()) return std::nullopt;
    auto recv_step = kdf_root_step(session_id_, own_dh_.public_key, packet.dh_pub,
                                   root_key_.span(), dh_recv->span());
    if (!recv_step.has_value()) return std::nullopt;
    candidate_root = std::move(recv_step->first);
    candidate_recv_ck = std::move(recv_step->second);
    candidate_recv_num = 0;
  } else {
    if (recv_chain_key_.size() != 32) return std::nullopt;
    candidate_recv_ck = SecureByteBuffer(recv_chain_key_.span());
    candidate_recv_num = recv_msg_num_;
  }

  // Reject replayed/already-consumed message numbers (not present in MKSKIPPED).
  if (packet.msg_num < candidate_recv_num) {
    return std::nullopt;
  }

  // Advance candidate chain key to packet.msg_num (bounded skip limit to prevent DoS),
  // stashing intermediate skipped keys for possible late arrival.
  if (packet.msg_num - candidate_recv_num > kMaxSkipPerPacket) {
    return std::nullopt;
  }

  SecureByteBuffer msg_key;
  while (candidate_recv_num < packet.msg_num) {
    auto step = kdf_chain_step(candidate_recv_ck.span());
    if (!step.has_value()) return std::nullopt;
    candidate_skipped.emplace_back(SkippedKeyId{packet.dh_pub, candidate_recv_num},
                                   std::move(step->first));
    candidate_recv_ck = std::move(step->second);
    ++candidate_recv_num;
  }
  {
    auto step = kdf_chain_step(candidate_recv_ck.span());
    if (!step.has_value()) return std::nullopt;
    msg_key = std::move(step->first);
    candidate_recv_ck = std::move(step->second);
    ++candidate_recv_num;
  }

  // Verify AEAD tag against session/endpoint/header/TTL AAD BEFORE committing state.
  auto pt = XChaCha20Poly1305Cipher::decrypt(msg_key.span(), packet.nonce, packet.ciphertext, aad);
  if (!pt.has_value()) {
    return std::nullopt;
  }

  // AEAD authenticated! Commit candidate skipped keys (enforcing global RAM cap with FIFO wipe).
  for (auto& [sk_id, sk_buf] : candidate_skipped) {
    if (skipped_keys_.find(sk_id) == skipped_keys_.end()) {
      while (skipped_keys_.size() >= kMaxSkippedMessageKeys && !skipped_key_order_.empty()) {
        const SkippedKeyId oldest = skipped_key_order_.front();
        skipped_key_order_.pop_front();
        if (auto oit = skipped_keys_.find(oldest); oit != skipped_keys_.end()) {
          oit->second.wipe();
          skipped_keys_.erase(oit);
        }
      }
      skipped_key_order_.push_back(sk_id);
      skipped_keys_.emplace(sk_id, std::move(sk_buf));
    }
  }

  // Commit ratchet state transition atomically now that AEAD authentication succeeded.
  if (dh_changed) {
    peer_dh_pub_ = packet.dh_pub;
    has_peer_dh_ = true;
    root_key_ = std::move(candidate_root);
    // Rotate our own ephemeral DH keypair for post-compromise security (PCS) and
    // record the completed sending chain length in prev_send_chain_len_ (PN) so the
    // peer can derive any still-in-flight messages from our previous chain.
    own_dh_.secret_key.wipe();
    own_dh_ = X25519KeyPair::generate();
    prev_send_chain_len_ = send_msg_num_;
    send_msg_num_ = 0;
    auto dh_send = x25519_shared_secret(own_dh_.secret_key, peer_dh_pub_);
    if (!dh_send.has_value()) return std::nullopt;
    auto send_step = kdf_root_step(session_id_, own_dh_.public_key, peer_dh_pub_,
                                   root_key_.span(), dh_send->span());
    if (!send_step.has_value()) return std::nullopt;
    root_key_ = std::move(send_step->first);
    send_chain_key_ = std::move(send_step->second);
  }
  recv_chain_key_ = std::move(candidate_recv_ck);
  recv_msg_num_ = candidate_recv_num;

  // Place decrypted plaintext in the volatile RAM-only burn buffer with authenticated TTL.
  const uint64_t vid = next_volatile_id_++;
  EphemeralBurnMessage msg;
  msg.volatile_id = vid;
  msg.plaintext = std::move(*pt);
  msg.expires_at_ms = now_ms + static_cast<int64_t>(packet.burn_after_read_sec) * 1000LL;
  volatile_messages_.push_back(std::move(msg));
  return vid;
}

std::optional<SecureByteBuffer> TrackBDoubleRatchetSession::read_and_burn(uint64_t volatile_id,
                                                                          int64_t now_ms) {
  // Always purge expired entries before attempting lookup.
  sweep_expired_messages(now_ms);
  for (auto it = volatile_messages_.begin(); it != volatile_messages_.end(); ++it) {
    if (it->volatile_id == volatile_id && !it->burned) {
      // Transfer ownership of the SecureByteBuffer to the caller and erase the slot.
      SecureByteBuffer out = std::move(it->plaintext);
      it->burned = true;
      volatile_messages_.erase(it);
      return out;
    }
  }
  return std::nullopt;
}

size_t TrackBDoubleRatchetSession::sweep_expired_messages(int64_t now_ms) noexcept {
  size_t burned_count = 0;
  for (auto it = volatile_messages_.begin(); it != volatile_messages_.end();) {
    if (now_ms >= it->expires_at_ms || it->burned) {
      it->plaintext.wipe();
      it = volatile_messages_.erase(it);
      ++burned_count;
    } else {
      ++it;
    }
  }
  return burned_count;
}

void TrackBDoubleRatchetSession::emergency_shutdown_wipe() noexcept {
  // Latch wiped_ first so any subsequent encrypt/decrypt calls immediately fail closed,
  // then zeroize every symmetric chain key, DH secret, peer public key, MKSKIPPED entry,
  // and unread volatile plaintext buffer in RAM.
  wiped_ = true;
  root_key_.wipe();
  send_chain_key_.wipe();
  recv_chain_key_.wipe();
  own_dh_.secret_key.wipe();
  shared::crypto::wipe_memory(peer_dh_pub_.data(), peer_dh_pub_.size());
  for (auto& [_, sk] : skipped_keys_) {
    sk.wipe();
  }
  skipped_keys_.clear();
  skipped_key_order_.clear();
  for (auto& m : volatile_messages_) {
    m.plaintext.wipe();
  }
  volatile_messages_.clear();
}

}  // namespace teleneko::client::crypto

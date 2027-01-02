/**
 * @file client_app_engine.cpp
 * @brief Implementation of the high-level thread-safe client application engine.
 *
 * Covers:
 * - Strict mutex locking discipline (`state_mutex_` never held across blocking
 *   RPC waits; `cb_mutex_` released before invoking `state_cb_`).
 * - Client-side zero-plaintext Track A epoch sealing (`seal_epoch_key_for_users`)
 *   and per-device X25519+XChaCha20 unsealing (`install_wrapped_epoch_key_locked`).
 * - Ed25519 `sig_sender` verification strictly BEFORE `DualKeyEnvelope` decryption,
 *   including revoked-device key prefetching for historical message verification.
 * - Optional OpenPGP/GPG auto-signing on outbound Track A messages.
 * - Encrypted `"TKV1"` vault load/save (EXT1/EXT2/EXT3 pins: `DB-1`, `DB-2`,
 *   `GPG-4`, `KEY-2`, `KEY-6`) with structural exclusion of Track B (`s_*`).
 * - Leave/kick local key & cache purge vs. soft-archive read-only retention (`BD-9`).
 * - Same-account `"TKS1"` historical epoch key push ingestion (`KEY-3`).
 * - Rotating resume-token reconnect recovery and thread-safe UI snapshots.
 */

#include "teleneko/client/session/client_app_engine.hpp"

#include <sodium.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <limits>
#include <unordered_set>

#include "client_app_engine_internal.hpp"
#include "control_frames.pb.h"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/epoch_key_distributor.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "track_a_frames.pb.h"

namespace teleneko::client::session {

namespace {

using shared::crypto::AuditPolicyConfig;
using shared::crypto::AuditPolicyMode;
using shared::crypto::AuditorPublicKey;
using shared::crypto::DualKeyEnvelope;
using shared::crypto::DualKeyEnvelopeContext;
using shared::crypto::EpochKeyDistributor;
using shared::crypto::SecureByteBuffer;
using shared::crypto::X25519KeyPair;
using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;
using shared::protocol::FrameMsgType;
using shared::protocol::FrameTrack;
using shared::protocol::MessageContentCodec;
using shared::protocol::ProtocolErrorCode;
using shared::protocol::StructuredMessageContent;

using detail::derive_ed25519_sk_from_seed;
using detail::now_utc_ms;
using detail::parse_audit_policy_from_auth_resp;
using detail::parse_proto;
using detail::serialize_proto;
using detail::wipe_string;

/**
 * @brief Order-independent structural equality check between two `AuditPolicyConfig`
 *        snapshots + versions (`DB-1` TOFU pin comparison).
 */
bool audit_policies_equal(uint32_t ver_a,
                          const AuditPolicyConfig& a,
                          uint32_t ver_b,
                          const AuditPolicyConfig& b) {
  if (ver_a != ver_b || a.mode != b.mode || a.auditors.size() != b.auditors.size()) {
    return false;
  }
  auto sorted_a = a.auditors;
  auto sorted_b = b.auditors;
  auto cmp = [](const AuditorPublicKey& x, const AuditorPublicKey& y) {
    if (x.auditor_id != y.auditor_id) return x.auditor_id < y.auditor_id;
    return x.public_key < y.public_key;
  };
  std::sort(sorted_a.begin(), sorted_a.end(), cmp);
  std::sort(sorted_b.begin(), sorted_b.end(), cmp);
  for (size_t i = 0; i < sorted_a.size(); ++i) {
    if (sorted_a[i].auditor_id != sorted_b[i].auditor_id ||
        sorted_a[i].public_key != sorted_b[i].public_key) {
      return false;
    }
  }
  return true;
}

/** @brief Converts `AuditPolicyMode` enum into canonical EXT3 vault string form. */
std::string audit_mode_to_string(AuditPolicyMode mode) {
  switch (mode) {
    case AuditPolicyMode::Single: return "single";
    case AuditPolicyMode::AnyOfN: return "any_of_n";
    case AuditPolicyMode::AllOfN: return "all_of_n";
  }
  return "single";
}

/**
 * @brief Extracts structurally valid `KEY-4` server checkpoint Ed25519 rotation
 *        certificates from a login/register auth response protobuf.
 */
template <typename AuthRespProto>
std::vector<shared::crypto::CheckpointKeyRotationCert> parse_checkpoint_rotations(
    const AuthRespProto& resp) {
  std::vector<shared::crypto::CheckpointKeyRotationCert> certs;
  certs.reserve(static_cast<size_t>(resp.checkpoint_key_rotations_size()));
  for (const auto& c : resp.checkpoint_key_rotations()) {
    if (c.old_ed25519_pub().size() != 32U || c.new_ed25519_pub().size() != 32U ||
        c.signed_by_old_key().size() != 64U) {
      continue;
    }
    shared::crypto::CheckpointKeyRotationCert cert;
    cert.key_version = c.key_version();
    std::memcpy(cert.old_ed25519_pub.data(), c.old_ed25519_pub().data(), 32U);
    std::memcpy(cert.new_ed25519_pub.data(), c.new_ed25519_pub().data(), 32U);
    cert.valid_from_ms = c.valid_from_ms();
    std::memcpy(cert.signed_by_old_key.data(), c.signed_by_old_key().data(), 64U);
    certs.push_back(cert);
  }
  return certs;
}

}  // namespace

ClientAppEngine::ClientAppEngine(config::ClientRuntimeConfig cfg)
    : cfg_(std::move(cfg)),
      session_(std::make_unique<AsyncClientSession>(cfg_.to_session_config())) {
  session_->set_event_callback([this](const ClientEvent& ev) { on_session_event(ev); });
}

ClientAppEngine::~ClientAppEngine() {
  // Teardown ordering:
  // 1. Latch shutting_down_ so no new reconnect recovery worker can spawn.
  // 2. Disconnect session (wipes Track B sessions, stops Asio thread, fails pending RPCs).
  // 3. Join any in-flight reconnect recovery thread before touching member state.
  // 4. Zeroize all static device private keys, Track A epoch keys, and resume token.
  shutting_down_.store(true, std::memory_order_release);
  disconnect();
  {
    std::lock_guard<std::mutex> rlock(recovery_mutex_);
    if (recovery_thread_.joinable()) {
      recovery_thread_.join();
    }
  }
  std::lock_guard<std::mutex> lock(state_mutex_);
  sodium_memzero(device_sign_seed_.data(), device_sign_seed_.size());
  sodium_memzero(device_dh_secret_.data(), device_dh_secret_.size());
  for (auto& [cid, epochs] : chat_epoch_keys_) {
    for (auto& [ep, key] : epochs) {
      sodium_memzero(key.data(), key.size());
    }
  }
  chat_epoch_keys_.clear();
  wipe_string(stored_creds_.resume_token);
}

void ClientAppEngine::set_state_change_callback(StateChangeCallback cb) {
  std::lock_guard<std::mutex> lock(cb_mutex_);
  state_cb_ = std::move(cb);
}

void ClientAppEngine::notify_ui() {
  // Copy callback under cb_mutex_ and invoke it unlocked so UI callbacks may
  // freely call snapshot() or submit commands without risking lock inversion.
  StateChangeCallback cb_copy;
  {
    std::lock_guard<std::mutex> lock(cb_mutex_);
    cb_copy = state_cb_;
  }
  if (cb_copy) {
    cb_copy();
  }
}

void ClientAppEngine::ensure_device_keys_locked() {
  if (device_keys_initialized_) return;
  if (sodium_init() < 0) return;

  // Generate fresh Ed25519 signing seed and static X25519 DH keypair for first-time login.
  randombytes_buf(device_sign_seed_.data(), device_sign_seed_.size());
  (void)derive_ed25519_sk_from_seed(device_sign_seed_, device_sign_pub_);

  const auto dh = X25519KeyPair::generate();
  std::memcpy(device_dh_secret_.data(), dh.secret_key.data(), 32U);
  device_dh_pub_ = dh.public_key;
  device_keys_initialized_ = true;
}

void ClientAppEngine::purge_chat_local_state_locked(const std::string& chat_id) {
  // BD-9: On voluntary leave or kick, immediately zeroize every Track A epoch key
  // (current + historical) for this chat and drop local sync/checkpoint metadata.
  if (auto it = chat_epoch_keys_.find(chat_id); it != chat_epoch_keys_.end()) {
    for (auto& [ep, key] : it->second) {
      sodium_memzero(key.data(), key.size());
    }
    chat_epoch_keys_.erase(it);
  }
  chat_synced_seq_.erase(chat_id);
  chats_.erase(chat_id);
  typing_state_.erase(chat_id);
  verified_checkpoints_.erase(chat_id);
}

bool ClientAppEngine::apply_checkpoint_key_rotations_locked(
    const std::array<uint8_t, 32>& srv_ckpt,
    const std::vector<shared::crypto::CheckpointKeyRotationCert>& certs) {
  // First connection (all-zero pin) adopts server_checkpoint_pub_ via TOFU.
  const bool had_pin = std::any_of(server_checkpoint_pub_.begin(), server_checkpoint_pub_.end(),
                                   [](uint8_t b) { return b != 0; });
  if (!had_pin || server_checkpoint_pub_ == srv_ckpt) {
    server_checkpoint_pub_ = srv_ckpt;
    return true;
  }
  // Subsequent key changes MUST form a valid signed KEY-4 chain from the previously
  // pinned key to the newly advertised key; unordered certs are chained iteratively.
  state::MerkleCheckpointVerifier verifier(server_checkpoint_pub_);
  bool advanced = true;
  while (advanced && verifier.pinned_public_key() != srv_ckpt) {
    advanced = false;
    for (const auto& cert : certs) {
      if (cert.old_ed25519_pub == verifier.pinned_public_key() &&
          verifier.apply_key_rotation_cert(cert)) {
        advanced = true;
        if (verifier.pinned_public_key() == srv_ckpt) break;
      }
    }
  }
  if (verifier.pinned_public_key() == srv_ckpt) {
    server_checkpoint_pub_ = srv_ckpt;
    return true;
  }
  return false;
}

void ClientAppEngine::evaluate_audit_policy_pin_locked(const AuditPolicyConfig& policy,
                                                       uint32_t key_ver) {
  if (!pinned_audit_policy_.has_value()) {
    pinned_audit_policy_ = policy;
    pinned_audit_key_version_ = key_ver;
    active_audit_policy_ = policy;
    active_audit_key_version_ = key_ver;
    pending_audit_policy_.reset();
    pending_audit_key_version_ = 0;
    audit_policy_pin_ok_ = true;
    audit_policy_changed_warning_ = false;
    return;
  }
  if (audit_policies_equal(pinned_audit_key_version_, *pinned_audit_policy_, key_ver, policy)) {
    active_audit_policy_ = policy;
    active_audit_key_version_ = key_ver;
    pending_audit_policy_.reset();
    pending_audit_key_version_ = 0;
    audit_policy_pin_ok_ = true;
    audit_policy_changed_warning_ = false;
    return;
  }
  // DB-1: Unexpected server audit policy mutation — raise warning and block Track A sends
  // until the user explicitly confirms via confirm_audit_policy_rotation().
  pending_audit_policy_ = policy;
  pending_audit_key_version_ = key_ver;
  audit_policy_pin_ok_ = false;
  audit_policy_changed_warning_ = true;
  last_status_message_ =
      "SECURITY WARNING: server audit policy/TAK public key changed without confirmation";
}

EngineResult<EmptyOk> ClientAppEngine::connect(std::chrono::milliseconds timeout) {
  {
    std::lock_guard<std::mutex> lock(connect_mutex_);
    connect_failed_ = false;
    connect_error_.clear();
  }

  if (!session_->is_connected()) {
    (void)session_->start();
  }

  std::unique_lock<std::mutex> lock(connect_mutex_);
  const bool ready = connect_cv_.wait_for(lock, timeout, [this]() {
    return session_->is_connected() || connect_failed_;
  });
  if (!ready) {
    return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InternalError,
                                          "timed out waiting for TLS 1.3 connection");
  }
  if (connect_failed_ && !session_->is_connected()) {
    return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InternalError,
                                          connect_error_.empty() ? "TLS 1.3 connection failed"
                                                                 : connect_error_);
  }
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

void ClientAppEngine::disconnect() {
  wipe_all_track_b_sessions();
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    authenticated_ = false;
    is_guest_ = false;
    has_authenticated_once_ = false;
    stored_creds_.valid = false;
    wipe_string(stored_creds_.resume_token);
  }
  fail_all_pending_rpcs(ProtocolErrorCode::InternalError, "client disconnected");
  if (session_) {
    session_->stop();
  }
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    connected_ = false;
    last_status_message_ = "disconnected";
  }
  notify_ui();
}

EngineResult<EmptyOk> ClientAppEngine::load_vault(const std::filesystem::path& path,
                                                  std::string_view passphrase) {
  std::string err;
  const auto data = storage::EncryptedLocalVault::load_from_file(path, passphrase, &err);
  if (!data.has_value()) {
    return EngineResult<EmptyOk>::failure(ProtocolErrorCode::AuthenticationFailed,
                                          err.empty() ? "failed to open vault" : err);
  }

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    user_id_ = data->user_id;
    username_ = data->username;
    device_id_ = data->device_id;
    device_name_ = data->device_name;
    device_sign_seed_ = data->device_sign_ed25519_seed;
    (void)derive_ed25519_sk_from_seed(device_sign_seed_, device_sign_pub_);
    device_dh_secret_ = data->device_dh_x25519_secret;
    if (const auto dh = X25519KeyPair::from_secret_key(device_dh_secret_)) {
      device_dh_pub_ = dh->public_key;
    }
    server_checkpoint_pub_ = data->server_checkpoint_ed25519_pub;
    device_keys_initialized_ = true;

    for (const auto& chat : data->track_a_chats) {
      chat_epoch_keys_[chat.chat_id][chat.epoch] = chat.epoch_key;
      chat_synced_seq_[chat.chat_id] = std::max(chat_synced_seq_[chat.chat_id], chat.last_synced_seq);
    }
    for (const auto& hk : data->historical_epoch_keys) {
      chat_epoch_keys_[hk.chat_id][hk.epoch] = hk.epoch_key;
    }
    for (const auto& pk : data->pinned_device_keys) {
      known_device_sign_pubs_[pk.user_id + ":" + pk.device_id] = pk.sign_ed25519_pub;
    }
    // EXT3: Restore DB-1 pinned AuditPolicyConfig.
    if (data->pinned_audit_policy.has_value()) {
      AuditPolicyConfig pol;
      pol.mode = shared::crypto::parse_audit_policy_mode(data->pinned_audit_policy->mode)
                     .value_or(AuditPolicyMode::Single);
      for (const auto& aud : data->pinned_audit_policy->auditors) {
        pol.auditors.push_back(AuditorPublicKey{aud.auditor_id, aud.tak_x25519_pub});
      }
      if (shared::crypto::validate_audit_policy_config(pol)) {
        pinned_audit_policy_ = pol;
        pinned_audit_key_version_ = data->pinned_audit_policy->audit_key_version;
        active_audit_policy_ = pol;
        active_audit_key_version_ = data->pinned_audit_policy->audit_key_version;
        audit_policy_pin_ok_ = true;
        audit_policy_changed_warning_ = false;
      }
    }
    // EXT3: Restore DB-2 pinned per-chat Merkle checkpoints.
    for (const auto& ckpt : data->pinned_merkle_checkpoints) {
      const auto expected_hash = state::MerkleCheckpointVerifier::compute_checkpoint_hash(
          ckpt.chat_id, ckpt.checkpoint_seq, ckpt.merkle_root);
      if (ckpt.checkpoint_hash != expected_hash) {
        continue;
      }
      state::ClientCheckpointView view;
      view.chat_id = ckpt.chat_id;
      view.checkpoint_seq = ckpt.checkpoint_seq;
      view.epoch = ckpt.epoch;
      view.range_start_seq = ckpt.range_start_seq;
      view.range_end_seq = ckpt.range_end_seq;
      view.prev_checkpoint_hash = ckpt.prev_checkpoint_hash;
      view.merkle_root = ckpt.merkle_root;
      view.server_sig = ckpt.server_sig;
      view.created_at_ms = ckpt.created_at_ms;
      verified_checkpoints_[view.chat_id] = std::move(view);
    }
    // EXT3: Restore GPG-4 pinned peer GPG fingerprints.
    for (const auto& gpg : data->pinned_gpg_keys) {
      pinned_gpg_keys_[gpg.user_id] = {
          MessageContentCodec::normalize_gpg_fingerprint(gpg.fingerprint), gpg.pinned_at_ms};
    }
    // EXT3: Restore KEY-2 trusted peer active device sets.
    for (const auto& dev : data->trusted_peer_devices) {
      trusted_peer_devices_[dev.user_id][dev.device_id] =
          TrustedPeerDeviceInfo{dev.sign_ed25519_pub, dev.dh_x25519_pub};
      known_device_sign_pubs_[dev.user_id + ":" + dev.device_id] = dev.sign_ed25519_pub;
    }
    // EXT3: Restore KEY-6 multi-SPKI TLS pin set when runtime config did not override it.
    const auto vault_pins = data->effective_pinned_spki_sha256s();
    if (!vault_pins.empty() && cfg_.pinned_server_spki_sha256.empty() &&
        cfg_.pinned_server_spki_sha256s.empty()) {
      cfg_.pinned_server_spki_sha256s = vault_pins;
    }
  }

  for (const auto& d : data->chat_drafts) {
    (void)message_index_.set_draft(d.chat_id, d.draft_text);
  }
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::save_vault(const std::filesystem::path& path,
                                                  std::string_view passphrase) const {
  storage::LocalVaultData data;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    data.server_host = cfg_.server_host;
    data.server_port = cfg_.server_port;
    data.user_id = user_id_;
    data.username = username_;
    data.device_id = device_id_;
    data.device_name = device_name_;
    data.device_sign_ed25519_seed = device_sign_seed_;
    data.device_dh_x25519_secret = device_dh_secret_;
    data.server_checkpoint_ed25519_pub = server_checkpoint_pub_;
    data.pinned_server_spki_sha256 = cfg_.pinned_server_spki_sha256;
    data.pinned_server_spki_sha256s = cfg_.pinned_server_spki_sha256s;
    for (const auto& [k, pub] : known_device_sign_pubs_) {
      const size_t sep = k.find(':');
      if (sep != std::string::npos && sep > 0 && sep + 1U < k.size()) {
        storage::VaultPinnedDeviceKey pk;
        pk.user_id = k.substr(0, sep);
        pk.device_id = k.substr(sep + 1U);
        pk.sign_ed25519_pub = pub;
        data.pinned_device_keys.push_back(std::move(pk));
      }
    }
    // EXT3: Persist DB-1 pinned AuditPolicyConfig.
    if (pinned_audit_policy_.has_value()) {
      storage::VaultPinnedAuditPolicy pol;
      pol.audit_key_version = pinned_audit_key_version_;
      pol.mode = audit_mode_to_string(pinned_audit_policy_->mode);
      pol.auditors.reserve(pinned_audit_policy_->auditors.size());
      for (const auto& aud : pinned_audit_policy_->auditors) {
        pol.auditors.push_back(storage::VaultPinnedAuditorKey{aud.auditor_id, aud.public_key});
      }
      data.pinned_audit_policy = std::move(pol);
    }
    // EXT3: Persist DB-2 verified Merkle checkpoints per Track A chat.
    for (const auto& [cid, ckpt] : verified_checkpoints_) {
      storage::VaultPinnedMerkleCheckpoint p;
      p.chat_id = ckpt.chat_id;
      p.checkpoint_seq = ckpt.checkpoint_seq;
      p.epoch = ckpt.epoch;
      p.range_start_seq = ckpt.range_start_seq;
      p.range_end_seq = ckpt.range_end_seq;
      p.prev_checkpoint_hash = ckpt.prev_checkpoint_hash;
      p.merkle_root = ckpt.merkle_root;
      p.checkpoint_hash = state::MerkleCheckpointVerifier::compute_checkpoint_hash(
          ckpt.chat_id, ckpt.checkpoint_seq, ckpt.merkle_root);
      p.server_sig = ckpt.server_sig;
      p.created_at_ms = ckpt.created_at_ms;
      data.pinned_merkle_checkpoints.push_back(std::move(p));
    }
    // EXT3: Persist GPG-4 peer GPG fingerprint TOFU pins.
    for (const auto& [uid, fp_pair] : pinned_gpg_keys_) {
      data.pinned_gpg_keys.push_back(
          storage::VaultPinnedGpgKey{uid, fp_pair.first, fp_pair.second});
    }
    // EXT3: Persist KEY-2 trusted peer active device sets.
    for (const auto& [uid, dev_map] : trusted_peer_devices_) {
      for (const auto& [did, info] : dev_map) {
        data.trusted_peer_devices.push_back(
            storage::VaultTrustedPeerDevice{uid, did, info.sign_ed25519_pub, info.dh_x25519_pub});
      }
    }

    // Split per-chat keys into the highest active epoch (base TKV1 section) and
    // older epochs (EXT1 historical section); Track B sessions are never serialized.
    for (const auto& [cid, epoch_map] : chat_epoch_keys_) {
      if (epoch_map.empty()) continue;
      uint64_t max_epoch = 0;
      for (const auto& [ep, _] : epoch_map) {
        if (ep > max_epoch) max_epoch = ep;
      }
      for (const auto& [ep, key] : epoch_map) {
        if (ep == max_epoch) {
          storage::VaultTrackAChatKeyState st;
          st.chat_id = cid;
          st.epoch = ep;
          st.epoch_key = key;
          const auto seq_it = chat_synced_seq_.find(cid);
          st.last_synced_seq = (seq_it != chat_synced_seq_.end()) ? seq_it->second : 0;
          data.track_a_chats.push_back(std::move(st));
        } else {
          storage::VaultHistoricalEpochKey hk;
          hk.chat_id = cid;
          hk.epoch = ep;
          hk.epoch_key = key;
          data.historical_epoch_keys.push_back(std::move(hk));
        }
      }
    }
  }

  for (const auto& [cid, text] : message_index_.export_drafts()) {
    data.chat_drafts.push_back(storage::VaultChatDraft{cid, text});
  }

  std::string err;
  if (!storage::EncryptedLocalVault::save_to_file(path, passphrase, data, &err)) {
    return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InternalError,
                                          err.empty() ? "failed to save vault" : err);
  }
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

void ClientAppEngine::fail_all_pending_rpcs(ProtocolErrorCode code, const std::string& reason) {
  std::unordered_map<uint16_t, std::shared_ptr<PendingRpc>> to_fail;
  {
    std::lock_guard<std::mutex> lock(rpc_mutex_);
    to_fail.swap(pending_rpcs_);
  }
  for (auto& [id, pending] : to_fail) {
    pending->promise.set_value(EngineResult<EvtResponseFrame>::failure(code, reason));
  }
}

EngineResult<EvtResponseFrame> ClientAppEngine::send_command_rpc(
    ClientCommand cmd,
    std::chrono::milliseconds timeout) {
  auto pending = std::make_shared<PendingRpc>();
  auto future = pending->promise.get_future();

  uint16_t req_id = 0;
  {
    // Hold rpc_mutex_ across submit() + map insertion so an immediate loopback reply
    // on the Asio thread cannot arrive before pending_rpcs_[req_id] is registered.
    std::lock_guard<std::mutex> lock(rpc_mutex_);
    req_id = session_->submit(std::move(cmd));
    if (req_id == 0) {
      return EngineResult<EvtResponseFrame>::failure(ProtocolErrorCode::InternalError,
                                                     "session not running or command serialization failed");
    }
    pending_rpcs_[req_id] = pending;
  }

  // Block without holding any engine mutex; clean up orphaned entry on timeout.
  if (future.wait_for(timeout) != std::future_status::ready) {
    std::lock_guard<std::mutex> lock(rpc_mutex_);
    pending_rpcs_.erase(req_id);
    return EngineResult<EvtResponseFrame>::failure(ProtocolErrorCode::InternalError,
                                                   "RPC timed out waiting for server response");
  }
  return future.get();
}

EngineResult<EvtResponseFrame> ClientAppEngine::send_rpc_frame(
    FrameTrack track,
    FrameMsgType msg_type,
    std::vector<uint8_t> payload,
    std::chrono::milliseconds timeout,
    uint16_t flags) {
  CmdSendWireFrame cmd;
  cmd.track = track;
  cmd.msg_type = msg_type;
  cmd.payload = std::move(payload);
  cmd.flags = flags;
  return send_command_rpc(std::move(cmd), timeout);
}

bool ClientAppEngine::install_wrapped_epoch_key_locked(const std::string& chat_id,
                                                       uint64_t epoch,
                                                       std::span<const uint8_t> wrapped_bundle) {
  // Registered users unseal by device_id (`d_*`); ephemeral guests unseal by principal ID (`g_*`).
  const std::string slot_id = is_guest_ ? user_id_ : device_id_;
  if (wrapped_bundle.empty() || slot_id.empty() || !device_keys_initialized_) {
    return false;
  }
  const auto entries = EpochKeyDistributor::decode_device_key_bundle(wrapped_bundle);
  if (!entries.has_value()) return false;

  SecureByteBuffer dh_sk(device_dh_secret_.size());
  std::memcpy(dh_sk.data(), device_dh_secret_.data(), device_dh_secret_.size());

  for (const auto& entry : *entries) {
    if (entry.device_id != slot_id) continue;
    const auto opened = EpochKeyDistributor::open_for_device(
        chat_id, epoch, slot_id, entry.sealed_blob, dh_sk);
    if (!opened.has_value() || opened->size() != 32U) continue;
    std::array<uint8_t, 32> key{};
    std::memcpy(key.data(), opened->data(), 32U);
    chat_epoch_keys_[chat_id][epoch] = key;
    return true;
  }
  return false;
}

std::optional<std::array<uint8_t, 32>> ClientAppEngine::lookup_epoch_key_locked(
    const std::string& chat_id,
    uint64_t epoch) const {
  const auto c_it = chat_epoch_keys_.find(chat_id);
  if (c_it == chat_epoch_keys_.end()) return std::nullopt;
  const auto e_it = c_it->second.find(epoch);
  if (e_it == c_it->second.end()) return std::nullopt;
  return e_it->second;
}

void ClientAppEngine::prefetch_sender_device_keys(
    const std::vector<std::pair<std::string, std::string>>& pairs,
    std::chrono::milliseconds timeout) {
  // Identify unique sender user_ids missing from the local TOFU device key cache under
  // state_mutex_, then issue network lookups *outside* state_mutex_ with include_revoked=true
  // so historical messages sent by now-revoked devices can still pass sig_sender verification.
  std::vector<std::string> users_to_fetch;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (is_guest_) return;
    std::unordered_set<std::string> queued;
    for (const auto& [uid, did] : pairs) {
      if (uid.empty() || did.empty()) continue;
      std::string lookup_key;
      lookup_key.reserve(uid.size() + 1U + did.size());
      lookup_key.append(uid);
      lookup_key.push_back(':');
      lookup_key.append(did);
      if (known_device_sign_pubs_.find(lookup_key) != known_device_sign_pubs_.end()) {
        continue;
      }
      if (queued.insert(uid).second) {
        users_to_fetch.push_back(uid);
      }
    }
  }
  for (const auto& uid : users_to_fetch) {
    (void)lookup_user_devices(uid, "", timeout, /*include_revoked=*/true);
  }
}

storage::CachedTrackAMessage ClientAppEngine::decode_sync_item_locked(
    const void* proto_sync_item) const {
  const auto& item = *static_cast<const teleneko::proto::track_a::SyncMessageItem*>(proto_sync_item);
  storage::CachedTrackAMessage out;
  out.chat_id = item.chat_id();
  out.message_id = item.message_id();
  out.chat_seq = item.chat_seq();
  out.sender_id = item.sender_id();
  out.sender_device_id = item.sender_device_id();
  out.epoch = item.epoch();
  out.created_at_ms = item.created_at_ms();
  out.is_recalled = item.is_recalled();
  out.reply_to_message_id = item.reply_to_message_id();
  out.reply_to_chat_seq = item.reply_to_chat_seq();
  out.reply_target_recalled = item.reply_target_recalled();
  out.mention_all = item.mention_all();
  for (const auto& m : item.mentioned_principal_ids()) {
    out.mentioned_principal_ids.push_back(m);
  }
  for (const auto& r : item.reactions()) {
    storage::CachedMessageReaction cr;
    cr.emoji = r.emoji();
    for (const auto& pid : r.principal_ids()) {
      cr.principal_ids.push_back(pid);
    }
    out.reactions.push_back(std::move(cr));
  }

  if (!item.is_recalled() && item.has_envelope()) {
    const auto& env_pb = item.envelope();
    // Security invariant: authenticate Ed25519 sig_sender strictly BEFORE attempting
    // AEAD decryption whenever the sender's device signing public key is cached,
    // failing closed on forged or tampered ciphertexts/metadata.
    if (!item.sender_device_id().empty()) {
      const auto kit = known_device_sign_pubs_.find(item.sender_id() + ":" + item.sender_device_id());
      if (kit != known_device_sign_pubs_.end()) {
        std::vector<std::string> media_refs;
        media_refs.reserve(static_cast<size_t>(item.media_sha256_refs_size()));
        for (const auto& ref : item.media_sha256_refs()) {
          media_refs.push_back(ref);
        }
        const auto to_span = [](const std::string& s) {
          return std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(s.data()), s.size());
        };
        const auto canonical = shared::crypto::canonical_track_a_message_payload(
            item.chat_id(), item.message_id(), item.sender_id(), item.sender_device_id(),
            item.epoch(), item.created_at_ms(), to_span(env_pb.ciphertext()),
            to_span(env_pb.content_nonce()), to_span(env_pb.wrapped_dek_group()),
            to_span(env_pb.group_wrap_nonce()), to_span(env_pb.wrapped_dek_audit()),
            env_pb.audit_key_version(), media_refs);
        if (item.sig_sender().size() != 64U ||
            !shared::crypto::ed25519_verify(canonical, to_span(item.sig_sender()), kit->second)) {
          out.decrypted_ok = false;
          out.signature_verified = false;
          return out;
        }
        out.signature_verified = true;
      }
    }

    const auto key = lookup_epoch_key_locked(item.chat_id(), item.epoch());
    if (key.has_value()) {
      if (env_pb.content_nonce().size() == 24U && env_pb.group_wrap_nonce().size() == 24U) {
        DualKeyEnvelope env;
        env.ciphertext.assign(env_pb.ciphertext().begin(), env_pb.ciphertext().end());
        std::memcpy(env.content_nonce.data(), env_pb.content_nonce().data(), 24U);
        env.wrapped_dek_group.assign(env_pb.wrapped_dek_group().begin(),
                                     env_pb.wrapped_dek_group().end());
        std::memcpy(env.group_wrap_nonce.data(), env_pb.group_wrap_nonce().data(), 24U);
        env.wrapped_dek_audit.assign(env_pb.wrapped_dek_audit().begin(),
                                     env_pb.wrapped_dek_audit().end());
        env.audit_key_version = env_pb.audit_key_version();

        DualKeyEnvelopeContext ctx{item.chat_id(), item.message_id(), item.epoch(),
                                   env_pb.audit_key_version()};
        const auto plain = shared::crypto::open_dual_key_envelope_as_member(ctx, env, *key);
        if (plain.has_value()) {
          if (const auto decoded = MessageContentCodec::decode(plain->span())) {
            out.content = *decoded;
            out.decrypted_ok = true;
            if (out.reply_target_recalled) {
              out.content.reply_quote.reset();
            }
          } else {
            // Fallback for legacy raw UTF-8 messages not wrapped in MessageContentPayload.
            out.content.kind = shared::protocol::MessageContentKind::Text;
            out.content.body.assign(reinterpret_cast<const char*>(plain->data()), plain->size());
            out.decrypted_ok = true;
          }
        }
      }
    }
  }
  return out;
}

EngineResult<AuthSessionInfo> ClientAppEngine::login(const std::string& username,
                                                     const std::string& password,
                                                     const std::string& totp_code,
                                                     const std::string& device_name,
                                                     std::chrono::milliseconds timeout) {
  CmdAuthenticateLogin cmd;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    ensure_device_keys_locked();
    cmd.username = username;
    cmd.password = password;
    cmd.totp_code = totp_code;
    cmd.device_id = device_id_;
    cmd.device_name = device_name.empty() ? "teleneko-tui" : device_name;
    cmd.device_sign_pub = device_sign_pub_;
    cmd.device_dh_pub = device_dh_pub_;
  }

  const auto rpc = send_command_rpc(std::move(cmd), timeout);
  if (!rpc.ok) {
    return EngineResult<AuthSessionInfo>::failure(rpc.code, rpc.error);
  }
  teleneko::proto::control::LoginResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<AuthSessionInfo>::failure(ProtocolErrorCode::BadFrameHeader,
                                                  "malformed LoginResponse payload");
  }

  AuditPolicyConfig policy;
  uint32_t key_ver = 1;
  if (!parse_audit_policy_from_auth_resp(resp, policy, key_ver)) {
    return EngineResult<AuthSessionInfo>::failure(ProtocolErrorCode::InternalError,
                                                  "server returned invalid audit policy config");
  }

  const auto ckpt_certs = parse_checkpoint_rotations(resp);
  AuthSessionInfo info;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    // Enforce TOFU pinning + KEY-4 signed rotation chain on server Merkle checkpoint key.
    if (resp.server_checkpoint_ed25519_pub().size() == 32U) {
      std::array<uint8_t, 32> srv_ckpt{};
      std::memcpy(srv_ckpt.data(), resp.server_checkpoint_ed25519_pub().data(), 32U);
      if (!apply_checkpoint_key_rotations_locked(srv_ckpt, ckpt_certs)) {
        return EngineResult<AuthSessionInfo>::failure(
            ProtocolErrorCode::InvalidSignature,
            "TOFU violation: server Merkle checkpoint Ed25519 public key changed without valid rotation cert");
      }
    }
    authenticated_ = true;
    is_guest_ = false;
    has_authenticated_once_ = true;
    user_id_ = resp.user_id();
    username_ = username;
    device_id_ = resp.device_id();
    device_name_ = device_name.empty() ? "teleneko-tui" : device_name;
    known_device_sign_pubs_[user_id_ + ":" + device_id_] = device_sign_pub_;
    last_status_message_ = "authenticated";
    evaluate_audit_policy_pin_locked(policy, key_ver);
    stored_creds_.username = username;
    wipe_string(stored_creds_.resume_token);
    stored_creds_.resume_token = resp.session_resume_token();
    stored_creds_.device_name = device_name_;
    stored_creds_.valid = !stored_creds_.resume_token.empty();

    info.user_id = user_id_;
    info.username = username_;
    info.device_id = device_id_;
    info.device_name = device_name_;
    info.active_audit_key_version = active_audit_key_version_;
    info.audit_policy_mode = active_audit_policy_.mode;
    info.auditor_count = active_audit_policy_.auditors.size();
    info.audit_policy_pin_ok = audit_policy_pin_ok_;
    info.audit_policy_changed_warning = audit_policy_changed_warning_;
  }
  notify_ui();
  return EngineResult<AuthSessionInfo>::success(std::move(info));
}

EngineResult<AuthSessionInfo> ClientAppEngine::login_with_resume_token(
    const std::string& username,
    const std::string& resume_token,
    const std::string& device_name,
    std::chrono::milliseconds timeout) {
  CmdAuthenticateLogin cmd;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    ensure_device_keys_locked();
    cmd.username = username;
    cmd.session_resume_token = resume_token;
    cmd.device_id = device_id_;
    cmd.device_name = device_name.empty() ? "teleneko-tui" : device_name;
    cmd.device_sign_pub = device_sign_pub_;
    cmd.device_dh_pub = device_dh_pub_;
  }

  const auto rpc = send_command_rpc(std::move(cmd), timeout);
  if (!rpc.ok) {
    return EngineResult<AuthSessionInfo>::failure(rpc.code, rpc.error);
  }
  teleneko::proto::control::LoginResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<AuthSessionInfo>::failure(ProtocolErrorCode::BadFrameHeader,
                                                  "malformed LoginResponse payload");
  }

  AuditPolicyConfig policy;
  uint32_t key_ver = 1;
  if (!parse_audit_policy_from_auth_resp(resp, policy, key_ver)) {
    return EngineResult<AuthSessionInfo>::failure(ProtocolErrorCode::InternalError,
                                                  "server returned invalid audit policy config");
  }

  const auto ckpt_certs = parse_checkpoint_rotations(resp);
  AuthSessionInfo info;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (resp.server_checkpoint_ed25519_pub().size() == 32U) {
      std::array<uint8_t, 32> srv_ckpt{};
      std::memcpy(srv_ckpt.data(), resp.server_checkpoint_ed25519_pub().data(), 32U);
      if (!apply_checkpoint_key_rotations_locked(srv_ckpt, ckpt_certs)) {
        return EngineResult<AuthSessionInfo>::failure(
            ProtocolErrorCode::InvalidSignature,
            "TOFU violation: server Merkle checkpoint Ed25519 public key changed without valid rotation cert");
      }
    }
    authenticated_ = true;
    is_guest_ = false;
    has_authenticated_once_ = true;
    user_id_ = resp.user_id();
    username_ = username;
    device_id_ = resp.device_id();
    device_name_ = device_name.empty() ? "teleneko-tui" : device_name;
    known_device_sign_pubs_[user_id_ + ":" + device_id_] = device_sign_pub_;
    last_status_message_ = "authenticated";
    evaluate_audit_policy_pin_locked(policy, key_ver);
    stored_creds_.username = username;
    wipe_string(stored_creds_.resume_token);
    stored_creds_.resume_token = resp.session_resume_token();
    stored_creds_.device_name = device_name_;
    stored_creds_.valid = !stored_creds_.resume_token.empty();

    info.user_id = user_id_;
    info.username = username_;
    info.device_id = device_id_;
    info.device_name = device_name_;
    info.active_audit_key_version = active_audit_key_version_;
    info.audit_policy_mode = active_audit_policy_.mode;
    info.auditor_count = active_audit_policy_.auditors.size();
    info.audit_policy_pin_ok = audit_policy_pin_ok_;
    info.audit_policy_changed_warning = audit_policy_changed_warning_;
  }
  notify_ui();
  return EngineResult<AuthSessionInfo>::success(std::move(info));
}

EngineResult<AuthSessionInfo> ClientAppEngine::register_with_invite(
    const std::string& invite_token,
    const std::string& username,
    const std::string& password,
    const std::string& device_name,
    std::chrono::milliseconds timeout) {
  CmdRegisterWithInvite cmd;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    ensure_device_keys_locked();
    cmd.invite_token = invite_token;
    cmd.username = username;
    cmd.password = password;
    cmd.device_name = device_name.empty() ? "teleneko-tui" : device_name;
    cmd.device_sign_pub = device_sign_pub_;
    cmd.device_dh_pub = device_dh_pub_;
  }

  const auto rpc = send_command_rpc(std::move(cmd), timeout);
  if (!rpc.ok) {
    return EngineResult<AuthSessionInfo>::failure(rpc.code, rpc.error);
  }
  teleneko::proto::control::RegisterWithInviteResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<AuthSessionInfo>::failure(ProtocolErrorCode::BadFrameHeader,
                                                  "malformed RegisterWithInviteResponse payload");
  }

  AuditPolicyConfig policy;
  uint32_t key_ver = 1;
  if (!parse_audit_policy_from_auth_resp(resp, policy, key_ver)) {
    return EngineResult<AuthSessionInfo>::failure(ProtocolErrorCode::InternalError,
                                                  "server returned invalid audit policy config");
  }

  const auto ckpt_certs = parse_checkpoint_rotations(resp);
  AuthSessionInfo info;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (resp.server_checkpoint_ed25519_pub().size() == 32U) {
      std::array<uint8_t, 32> srv_ckpt{};
      std::memcpy(srv_ckpt.data(), resp.server_checkpoint_ed25519_pub().data(), 32U);
      if (!apply_checkpoint_key_rotations_locked(srv_ckpt, ckpt_certs)) {
        return EngineResult<AuthSessionInfo>::failure(
            ProtocolErrorCode::InvalidSignature,
            "TOFU violation: server Merkle checkpoint Ed25519 public key changed without valid rotation cert");
      }
    }
    authenticated_ = true;
    is_guest_ = false;
    has_authenticated_once_ = true;
    user_id_ = resp.user_id();
    username_ = username;
    device_id_ = resp.device_id();
    device_name_ = device_name.empty() ? "teleneko-tui" : device_name;
    known_device_sign_pubs_[user_id_ + ":" + device_id_] = device_sign_pub_;
    last_status_message_ = "registered";
    evaluate_audit_policy_pin_locked(policy, key_ver);
    stored_creds_.username = username;
    wipe_string(stored_creds_.resume_token);
    stored_creds_.resume_token = resp.session_resume_token();
    stored_creds_.device_name = device_name_;
    stored_creds_.valid = !stored_creds_.resume_token.empty();

    info.user_id = user_id_;
    info.username = username_;
    info.device_id = device_id_;
    info.device_name = device_name_;
    info.active_audit_key_version = active_audit_key_version_;
    info.audit_policy_mode = active_audit_policy_.mode;
    info.auditor_count = active_audit_policy_.auditors.size();
    info.audit_policy_pin_ok = audit_policy_pin_ok_;
    info.audit_policy_changed_warning = audit_policy_changed_warning_;
  }
  notify_ui();
  return EngineResult<AuthSessionInfo>::success(std::move(info));
}

EngineResult<std::vector<ChatSummaryView>> ClientAppEngine::refresh_chats(
    std::chrono::milliseconds timeout) {
  (void)process_pending_historical_key_bundles(timeout);
  teleneko::proto::track_a::ListChatsRequest req;
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAListChats,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) {
    return EngineResult<std::vector<ChatSummaryView>>::failure(rpc.code, rpc.error);
  }
  teleneko::proto::track_a::ListChatsResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<std::vector<ChatSummaryView>>::failure(ProtocolErrorCode::BadFrameHeader,
                                                               "malformed ListChatsResponse");
  }

  std::vector<ChatSummaryView> list;
  list.reserve(static_cast<size_t>(resp.chats_size()));
  std::vector<std::string> departed_chat_ids;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto old_chats = std::move(chats_);
    chats_.clear();
    for (const auto& c : resp.chats()) {
      if (!c.wrapped_epoch_key_for_devices().empty()) {
        (void)install_wrapped_epoch_key_locked(
            c.chat_id(), c.current_epoch(),
            std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(c.wrapped_epoch_key_for_devices().data()),
                c.wrapped_epoch_key_for_devices().size()));
      }
      ChatSummaryView view;
      view.chat_id = c.chat_id();
      if (!c.announcement_id().empty() || !c.announcement_blob().empty()) {
        view.latest_announcement_id = c.announcement_id();
        view.latest_announcement_blob.assign(c.announcement_blob().begin(),
                                             c.announcement_blob().end());
        view.latest_announcement_sig.assign(c.announcement_sig().begin(),
                                            c.announcement_sig().end());
      } else if (const auto old_it = old_chats.find(view.chat_id); old_it != old_chats.end()) {
        view.latest_announcement_id = old_it->second.latest_announcement_id;
        view.latest_announcement_blob = old_it->second.latest_announcement_blob;
        view.latest_announcement_sig = old_it->second.latest_announcement_sig;
      }
      view.chat_type = c.chat_type();
      view.title = c.title();
      view.current_epoch = c.current_epoch();
      view.latest_chat_seq = c.latest_chat_seq();
      view.last_read_seq = c.last_read_seq();
      view.unread_count = c.unread_count();
      view.unread_mention_count = c.unread_mention_count();
      view.my_role = c.my_role();
      view.my_permission_mask = c.my_permission_mask();
      for (const auto& pid : c.pinned_message_ids()) {
        view.pinned_message_ids.push_back(pid);
      }
      view.notifications_muted_until_ms = c.notifications_muted_until_ms();
      view.my_muted_until_ms = c.my_muted_until_ms();
      view.slow_mode_max_msgs_per_min = c.slow_mode_max_msgs_per_min();
      view.has_epoch_key = lookup_epoch_key_locked(c.chat_id(), c.current_epoch()).has_value();
      view.needs_epoch_rotation = c.needs_epoch_rotation();
      view.status = c.status().empty() ? "active" : c.status();
      view.is_archived = (view.status == "archived");
      view.archived_at_ms = c.archived_at_ms();

      chats_[view.chat_id] = view;
      list.push_back(std::move(view));
    }
    // BD-9: Any chat we previously belonged to that disappeared from ListChatsResponse
    // (left or kicked while offline) must have its local cache, drafts, and K_epoch purged.
    for (const auto& [old_cid, _] : old_chats) {
      if (chats_.find(old_cid) == chats_.end()) {
        purge_chat_local_state_locked(old_cid);
        departed_chat_ids.push_back(old_cid);
      }
    }
  }
  for (const auto& cid : departed_chat_ids) {
    message_index_.purge_chat(cid);
  }
  notify_ui();
  return EngineResult<std::vector<ChatSummaryView>>::success(std::move(list));
}

std::optional<std::unordered_map<std::string, std::vector<uint8_t>>>
ClientAppEngine::seal_epoch_key_for_users(const std::string& chat_id,
                                          uint64_t epoch,
                                          std::span<const uint8_t> epoch_key,
                                          const std::vector<std::string>& user_ids,
                                          std::chrono::milliseconds timeout,
                                          bool allow_unverified_own_devices) {
  if (epoch_key.size() != EpochKeyDistributor::kEpochKeyBytes || user_ids.empty()) {
    return std::nullopt;
  }
  std::string self_uid;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    self_uid = user_id_;
  }
  std::unordered_set<std::string> unique_uids;
  for (const auto& uid : user_ids) {
    const auto parsed = PrefixedUuidV7::parse(uid);
    if (!parsed.has_value() || !parsed->is_registered_user()) {
      // Guest ephemeral X25519 keys are server-scoped; let server seal mixed guest groups.
      return std::nullopt;
    }
    unique_uids.insert(uid);
  }

  std::unordered_map<std::string, std::vector<uint8_t>> bundles;
  for (const auto& uid : unique_uids) {
    const auto dir = lookup_user_devices(uid, "", timeout);
    if (!dir.ok || dir.value->devices.empty()) {
      return std::nullopt;
    }
    std::vector<shared::crypto::DeviceWrappedEpochKey> wrapped;
    wrapped.reserve(dir.value->devices.size());
    for (const auto& dev : dir.value->devices) {
      if (dev.is_revoked) continue;
      // KEY-2: Never automatically seal Track A K_epoch to unverified/unendorsed peer devices
      // (defends against server-side ghost device injection).
      const bool is_own = (uid == self_uid);
      if (!dev.trusted && !(is_own && allow_unverified_own_devices)) {
        continue;
      }
      const auto sealed = EpochKeyDistributor::seal_for_device(
          chat_id, epoch, dev.device_id, epoch_key, dev.dh_x25519_pub);
      if (!sealed.has_value()) {
        return std::nullopt;
      }
      wrapped.push_back(shared::crypto::DeviceWrappedEpochKey{dev.device_id, *sealed});
    }
    if (wrapped.empty()) {
      return std::nullopt;
    }
    bundles.emplace(uid, EpochKeyDistributor::encode_device_key_bundle(wrapped));
  }
  return bundles;
}

EngineResult<std::string> ClientAppEngine::create_chat(
    const std::string& chat_type,
    const std::string& title,
    const std::vector<std::string>& initial_member_ids,
    std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::CreateChatRequest req;
  req.set_chat_type(chat_type);
  req.set_title(title);
  for (const auto& mid : initial_member_ids) {
    req.add_initial_member_ids(mid);
  }

  // Client-driven E2EE epoch 1 key generation: seal locally to all participating devices
  // so the server never generates or observes the plaintext Track A epoch key.
  std::string self_uid;
  bool guest_mode = false;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    self_uid = user_id_;
    guest_mode = is_guest_;
  }
  if (!guest_mode && !self_uid.empty()) {
    const std::string client_chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
    const auto fresh_key = SecureByteBuffer::random(EpochKeyDistributor::kEpochKeyBytes);
    std::vector<std::string> all_uids = initial_member_ids;
    all_uids.push_back(self_uid);
    if (const auto bundles = seal_epoch_key_for_users(
            client_chat_id, 1U, fresh_key.span(), all_uids, timeout);
        bundles.has_value()) {
      req.set_client_chat_id(client_chat_id);
      for (const auto& [pid, bundle] : *bundles) {
        auto* entry = req.add_client_wrapped_epoch_keys();
        entry->set_principal_id(pid);
        entry->set_wrapped_epoch_key_for_devices(bundle.data(), bundle.size());
      }
    }
  }

  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackACreateChat,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) {
    return EngineResult<std::string>::failure(rpc.code, rpc.error);
  }
  teleneko::proto::track_a::CreateChatResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<std::string>::failure(ProtocolErrorCode::BadFrameHeader,
                                              "malformed CreateChatResponse");
  }
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!resp.my_wrapped_epoch_key_for_devices().empty()) {
      (void)install_wrapped_epoch_key_locked(
          resp.chat_id(), resp.current_epoch(),
          std::span<const uint8_t>(
              reinterpret_cast<const uint8_t*>(resp.my_wrapped_epoch_key_for_devices().data()),
              resp.my_wrapped_epoch_key_for_devices().size()));
    }
  }
  (void)refresh_chats(timeout);
  return EngineResult<std::string>::success(resp.chat_id());
}

EngineResult<std::vector<PublicChatView>> ClientAppEngine::list_public_chats(
    const std::string& query,
    uint32_t limit,
    std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::ListPublicChatsRequest req;
  req.set_query(query);
  req.set_limit(limit);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAListPublicChats,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) {
    return EngineResult<std::vector<PublicChatView>>::failure(rpc.code, rpc.error);
  }
  teleneko::proto::track_a::ListPublicChatsResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<std::vector<PublicChatView>>::failure(ProtocolErrorCode::BadFrameHeader,
                                                              "malformed ListPublicChatsResponse");
  }
  std::vector<PublicChatView> out;
  out.reserve(static_cast<size_t>(resp.chats_size()));
  for (const auto& c : resp.chats()) {
    out.push_back(PublicChatView{c.chat_id(), c.title(), c.member_count()});
  }
  return EngineResult<std::vector<PublicChatView>>::success(std::move(out));
}

EngineResult<EmptyOk> ClientAppEngine::join_public_chat(const std::string& chat_id,
                                                        std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::JoinPublicChatRequest req;
  req.set_chat_id(chat_id);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAJoinPublicChat,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) {
    return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  }
  (void)refresh_chats(timeout);
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<std::vector<ChatMemberView>> ClientAppEngine::list_members(
    const std::string& chat_id,
    std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::ListMembersRequest req;
  req.set_chat_id(chat_id);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAListMembers,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) {
    return EngineResult<std::vector<ChatMemberView>>::failure(rpc.code, rpc.error);
  }
  teleneko::proto::track_a::ListMembersResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<std::vector<ChatMemberView>>::failure(ProtocolErrorCode::BadFrameHeader,
                                                              "malformed ListMembersResponse");
  }
  std::vector<ChatMemberView> out;
  out.reserve(static_cast<size_t>(resp.members_size()));
  for (const auto& m : resp.members()) {
    out.push_back(ChatMemberView{m.principal_id(), m.role(), m.permission_mask(),
                                 m.joined_epoch(), m.last_read_seq(), m.muted_until_ms()});
  }
  return EngineResult<std::vector<ChatMemberView>>::success(std::move(out));
}

EngineResult<EmptyOk> ClientAppEngine::invite_member(const std::string& chat_id,
                                                     const std::string& target_principal_id,
                                                     const std::string& role,
                                                     std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::InviteMemberRequest req;
  req.set_chat_id(chat_id);
  req.set_target_principal_id(target_principal_id);
  req.set_role(role);

  // Attempt client-driven E2EE epoch key rotation so the server never sees the plaintext key.
  uint64_t next_epoch = 0;
  bool guest_mode = false;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    guest_mode = is_guest_;
    if (const auto it = chats_.find(chat_id); it != chats_.end()) {
      next_epoch = it->second.current_epoch + 1U;
    }
  }
  if (!guest_mode && next_epoch > 1U) {
    if (const auto members = list_members(chat_id, timeout); members.ok) {
      std::vector<std::string> all_uids;
      all_uids.reserve(members.value->size() + 1U);
      for (const auto& m : *members.value) {
        all_uids.push_back(m.principal_id);
      }
      all_uids.push_back(target_principal_id);
      const auto fresh_key = SecureByteBuffer::random(EpochKeyDistributor::kEpochKeyBytes);
      if (const auto bundles = seal_epoch_key_for_users(
              chat_id, next_epoch, fresh_key.span(), all_uids, timeout);
          bundles.has_value()) {
        for (const auto& [pid, bundle] : *bundles) {
          auto* entry = req.add_client_wrapped_epoch_keys();
          entry->set_principal_id(pid);
          entry->set_wrapped_epoch_key_for_devices(bundle.data(), bundle.size());
        }
      }
    }
  }

  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAInviteMember,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  (void)refresh_chats(timeout);
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::kick_member(const std::string& chat_id,
                                                   const std::string& target_principal_id,
                                                   std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::KickMemberRequest req;
  req.set_chat_id(chat_id);
  req.set_target_principal_id(target_principal_id);

  // Attempt client-driven E2EE epoch rotation for all remaining members (zero-plaintext server).
  uint64_t next_epoch = 0;
  bool guest_mode = false;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    guest_mode = is_guest_;
    if (const auto it = chats_.find(chat_id); it != chats_.end()) {
      next_epoch = it->second.current_epoch + 1U;
    }
  }
  if (!guest_mode && next_epoch > 1U) {
    if (const auto members = list_members(chat_id, timeout); members.ok) {
      std::vector<std::string> remaining_uids;
      for (const auto& m : *members.value) {
        if (m.principal_id != target_principal_id) {
          remaining_uids.push_back(m.principal_id);
        }
      }
      const auto fresh_key = SecureByteBuffer::random(EpochKeyDistributor::kEpochKeyBytes);
      if (const auto bundles = seal_epoch_key_for_users(
              chat_id, next_epoch, fresh_key.span(), remaining_uids, timeout);
          bundles.has_value()) {
        for (const auto& [pid, bundle] : *bundles) {
          auto* entry = req.add_client_wrapped_epoch_keys();
          entry->set_principal_id(pid);
          entry->set_wrapped_epoch_key_for_devices(bundle.data(), bundle.size());
        }
      }
    }
  }

  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAKickMember,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  (void)refresh_chats(timeout);
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<uint32_t> ClientAppEngine::sync_epoch_keys_to_own_devices(
    const std::string& chat_id,
    std::chrono::milliseconds timeout) {
  std::string self_uid;
  uint64_t current_epoch = 0;
  std::array<uint8_t, 32> epoch_key{};
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!authenticated_ || is_guest_ || user_id_.empty()) {
      return EngineResult<uint32_t>::failure(ProtocolErrorCode::Forbidden,
                                             "registered user authentication required");
    }
    const auto cit = chats_.find(chat_id);
    if (cit == chats_.end()) {
      return EngineResult<uint32_t>::failure(ProtocolErrorCode::NotFound,
                                             "chat not found in local state");
    }
    current_epoch = cit->second.current_epoch;
    const auto key_opt = lookup_epoch_key_locked(chat_id, current_epoch);
    if (!key_opt.has_value()) {
      return EngineResult<uint32_t>::failure(ProtocolErrorCode::NotFound,
                                             "local device does not hold current epoch key");
    }
    self_uid = user_id_;
    epoch_key = *key_opt;
  }

  const auto bundles = seal_epoch_key_for_users(
      chat_id, current_epoch, epoch_key, {self_uid}, timeout,
      /*allow_unverified_own_devices=*/true);
  sodium_memzero(epoch_key.data(), epoch_key.size());
  if (!bundles.has_value() || bundles->empty()) {
    return EngineResult<uint32_t>::failure(ProtocolErrorCode::InternalError,
                                           "failed to seal epoch key to own active devices");
  }

  teleneko::proto::track_a::DistributeEpochKeysRequest req;
  req.set_chat_id(chat_id);
  req.set_epoch(current_epoch);
  for (const auto& [pid, bundle] : *bundles) {
    auto* entry = req.add_member_keys();
    entry->set_principal_id(pid);
    entry->set_wrapped_epoch_key_for_devices(bundle.data(), bundle.size());
  }

  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackADistributeEpochKeys,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<uint32_t>::failure(rpc.code, rpc.error);
  teleneko::proto::track_a::DistributeEpochKeysResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<uint32_t>::failure(ProtocolErrorCode::BadFrameHeader,
                                           "malformed DistributeEpochKeysResponse");
  }
  return EngineResult<uint32_t>::success(resp.updated_members());
}

EngineResult<EmptyOk> ClientAppEngine::leave_chat(const std::string& chat_id,
                                                  std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::LeaveChatRequest req;
  req.set_chat_id(chat_id);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackALeaveChat,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  // BD-9: Immediately purge local search index, draft, and Track A K_epoch keys on voluntary leave.
  message_index_.purge_chat(chat_id);
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    purge_chat_local_state_locked(chat_id);
  }
  notify_ui();
  (void)refresh_chats(timeout);
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::rename_chat(const std::string& chat_id,
                                                   const std::string& new_title,
                                                   std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::RenameChatRequest req;
  req.set_chat_id(chat_id);
  req.set_new_title(new_title);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackARenameChat,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  (void)refresh_chats(timeout);
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<SendMessageResult> ClientAppEngine::send_track_a_message(
    const std::string& chat_id,
    StructuredMessageContent content,
    std::chrono::milliseconds timeout) {
  if (content.client_sent_at_ms == 0) {
    content.client_sent_at_ms = now_utc_ms();
  }
  // Optional GPG auto-signing: attach an armored detached OpenPGP signature over
  // the canonical message content BEFORE sealing into the Track A DualKeyEnvelope.
  if (cfg_.gpg_auto_sign_messages && !cfg_.gpg_key_fingerprint.empty() &&
      !content.gpg_signature.has_value()) {
    const auto gpg_res = crypto::GpgDetachedSigner::sign_message_content(
        content, cfg_.gpg_key_fingerprint);
    if (!gpg_res.ok) {
      return EngineResult<SendMessageResult>::failure(
          ProtocolErrorCode::InvalidSignature,
          "GPG auto-sign failed: " + gpg_res.diagnostic);
    }
  }
  std::string codec_err;
  const auto plain_bytes = MessageContentCodec::encode(content, &codec_err);
  if (!plain_bytes.has_value()) {
    return EngineResult<SendMessageResult>::failure(ProtocolErrorCode::BadFrameHeader,
                                                    codec_err.empty() ? "invalid message content"
                                                                      : codec_err);
  }

  const std::string message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const int64_t created_at_ms = content.client_sent_at_ms;

  auto build_request = [&](teleneko::proto::track_a::SendMessageRequest& req,
                           uint64_t& epoch_out,
                           std::string& sender_id_out,
                           std::string& sender_device_id_out) -> EngineResult<EmptyOk> {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!authenticated_) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::AuthenticationFailed,
                                            "client is not authenticated");
    }
    // DB-1: Hard-block Track A sending while an unconfirmed server audit policy mutation is active.
    if (audit_policy_changed_warning_ || !audit_policy_pin_ok_) {
      return EngineResult<EmptyOk>::failure(
          ProtocolErrorCode::Forbidden,
          "Track A sending blocked: server audit policy/TAK public key changed without confirmation");
    }
    epoch_out = 1;
    const auto chat_it = chats_.find(chat_id);
    if (chat_it != chats_.end()) {
      // BD-9: Soft-archived chats are strictly read-only on client and server.
      if (chat_it->second.is_archived) {
        return EngineResult<EmptyOk>::failure(ProtocolErrorCode::Forbidden,
                                              "chat is archived (read-only)");
      }
      epoch_out = chat_it->second.current_epoch;
    }
    const auto epoch_key = lookup_epoch_key_locked(chat_id, epoch_out);
    if (!epoch_key.has_value()) {
      return EngineResult<EmptyOk>::failure(
          ProtocolErrorCode::NotFound, "missing decrypted epoch key for chat (call refresh_chats)");
    }

    DualKeyEnvelopeContext ctx{chat_id, message_id, epoch_out, active_audit_key_version_};
    const auto env = shared::crypto::seal_dual_key_envelope(
        ctx, *plain_bytes, *epoch_key, active_audit_policy_);
    if (!env.has_value()) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InternalError,
                                            "failed to seal Track A DualKeyEnvelope");
    }

    std::vector<std::string> media_refs;
    media_refs.reserve(content.attachments.size());
    for (const auto& att : content.attachments) {
      media_refs.push_back(att.sha256_hex);
    }

    std::array<uint8_t, 32> pk_tmp{};
    const auto ed_sk = derive_ed25519_sk_from_seed(device_sign_seed_, pk_tmp);
    const auto canonical = shared::crypto::canonical_track_a_message_payload(
        chat_id, message_id, user_id_, device_id_, epoch_out, created_at_ms, env->ciphertext,
        env->content_nonce, env->wrapped_dek_group, env->group_wrap_nonce, env->wrapped_dek_audit,
        env->audit_key_version, media_refs);
    const auto sig = shared::crypto::ed25519_sign(canonical, ed_sk);
    if (!sig.has_value()) {
      return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InternalError,
                                            "failed to sign Track A message");
    }

    sender_id_out = user_id_;
    sender_device_id_out = device_id_;

    req.Clear();
    req.set_chat_id(chat_id);
    req.set_message_id(message_id);
    req.set_epoch(epoch_out);
    req.set_created_at_ms(created_at_ms);
    auto* env_pb = req.mutable_envelope();
    env_pb->set_ciphertext(env->ciphertext.data(), env->ciphertext.size());
    env_pb->set_content_nonce(env->content_nonce.data(), env->content_nonce.size());
    env_pb->set_wrapped_dek_group(env->wrapped_dek_group.data(), env->wrapped_dek_group.size());
    env_pb->set_group_wrap_nonce(env->group_wrap_nonce.data(), env->group_wrap_nonce.size());
    env_pb->set_wrapped_dek_audit(env->wrapped_dek_audit.data(), env->wrapped_dek_audit.size());
    env_pb->set_audit_key_version(env->audit_key_version);
    for (const auto& ref : media_refs) {
      req.add_media_sha256_refs(ref);
    }
    req.set_sig_sender(sig->data(), sig->size());
    if (!content.reply_to_message_id.empty()) {
      req.set_reply_to_message_id(content.reply_to_message_id);
    }
    for (const auto& m : content.mentions) {
      req.add_mentioned_principal_ids(m.principal_id);
    }
    req.set_mention_all(content.mention_all);
    return EngineResult<EmptyOk>::success(EmptyOk{});
  };

  teleneko::proto::track_a::SendMessageRequest req;
  uint64_t epoch = 1;
  std::string sender_id;
  std::string sender_device_id;

  auto built = build_request(req, epoch, sender_id, sender_device_id);
  // If local epoch key is missing (e.g., freshly joined chat), refresh chats once and retry build.
  if (!built.ok && built.code == ProtocolErrorCode::NotFound) {
    (void)refresh_chats(timeout);
    built = build_request(req, epoch, sender_id, sender_device_id);
  }
  if (!built.ok) {
    return EngineResult<SendMessageResult>::failure(built.code, built.error);
  }

  auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackASendMessage,
                            serialize_proto(req), timeout);
  // Transparently recover from a concurrent epoch rotation race: refresh chat keys and
  // re-seal + re-sign the message once under the new epoch.
  if (!rpc.ok && rpc.code == ProtocolErrorCode::Forbidden &&
      rpc.error.find("epoch") != std::string::npos) {
    (void)refresh_chats(timeout);
    built = build_request(req, epoch, sender_id, sender_device_id);
    if (!built.ok) {
      return EngineResult<SendMessageResult>::failure(built.code, built.error);
    }
    rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackASendMessage,
                         serialize_proto(req), timeout);
  }
  if (!rpc.ok) {
    return EngineResult<SendMessageResult>::failure(rpc.code, rpc.error);
  }
  teleneko::proto::track_a::SendMessageAck ack;
  if (!parse_proto(rpc.value->payload, ack)) {
    return EngineResult<SendMessageResult>::failure(ProtocolErrorCode::BadFrameHeader,
                                                    "malformed SendMessageAck");
  }

  storage::CachedTrackAMessage cached;
  cached.chat_id = ack.chat_id();
  cached.message_id = ack.message_id();
  cached.chat_seq = ack.chat_seq();
  cached.sender_id = std::move(sender_id);
  cached.sender_device_id = std::move(sender_device_id);
  cached.epoch = epoch;
  cached.created_at_ms = created_at_ms;
  cached.is_recalled = false;
  cached.decrypted_ok = true;
  cached.signature_verified = true;
  cached.reply_to_message_id = content.reply_to_message_id;
  cached.mention_all = content.mention_all;
  for (const auto& m : content.mentions) {
    cached.mentioned_principal_ids.push_back(m.principal_id);
  }
  cached.content = std::move(content);
  (void)message_index_.upsert_message(std::move(cached));

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    chat_synced_seq_[chat_id] = std::max(chat_synced_seq_[chat_id], ack.chat_seq());
    auto it = chats_.find(chat_id);
    if (it != chats_.end()) {
      it->second.latest_chat_seq = std::max(it->second.latest_chat_seq, ack.chat_seq());
    }
  }
  notify_ui();

  return EngineResult<SendMessageResult>::success(
      SendMessageResult{ack.chat_id(), ack.message_id(), ack.chat_seq()});
}

EngineResult<SyncPageView> ClientAppEngine::sync_chat_latest(const std::string& chat_id,
                                                             uint32_t limit,
                                                             bool enforce_auto_sync_window,
                                                             std::chrono::milliseconds timeout) {
  (void)process_pending_historical_key_bundles(timeout);
  teleneko::proto::track_a::SyncPageRequest req;
  req.set_chat_id(chat_id);
  req.set_before_chat_seq(std::numeric_limits<uint64_t>::max());
  req.set_limit(limit == 0 ? cfg_.page_size : limit);

  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackASyncRequest,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<SyncPageView>::failure(rpc.code, rpc.error);

  teleneko::proto::track_a::SyncPageResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<SyncPageView>::failure(ProtocolErrorCode::BadFrameHeader,
                                               "malformed SyncPageResponse");
  }

  const int64_t window_cutoff_ms =
      enforce_auto_sync_window
          ? (now_utc_ms() - static_cast<int64_t>(cfg_.auto_sync_window_days) * 86'400'000LL)
          : 0;

  SyncPageView view;
  view.chat_id = resp.chat_id();
  view.next_after_chat_seq = resp.next_after_chat_seq();
  view.earliest_chat_seq = resp.earliest_chat_seq();
  view.has_more = resp.has_more();
  view.effective_cutoff_ms = resp.effective_cutoff_ms();

  {
    std::vector<std::pair<std::string, std::string>> senders;
    senders.reserve(static_cast<size_t>(resp.items_size()));
    for (const auto& item : resp.items()) {
      if (!item.is_recalled() && !item.sender_device_id().empty()) {
        senders.emplace_back(item.sender_id(), item.sender_device_id());
      }
    }
    prefetch_sender_device_keys(senders, timeout);
  }

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (const auto& item : resp.items()) {
      if (enforce_auto_sync_window && item.created_at_ms() < window_cutoff_ms) {
        view.has_more = true;
        continue;
      }
      auto decoded = decode_sync_item_locked(&item);
      chat_synced_seq_[chat_id] = std::max(chat_synced_seq_[chat_id], decoded.chat_seq);
      view.items.push_back(decoded);
      (void)message_index_.upsert_message(std::move(decoded));
    }
  }
  notify_ui();
  return EngineResult<SyncPageView>::success(std::move(view));
}

EngineResult<SyncPageView> ClientAppEngine::sync_chat_older(const std::string& chat_id,
                                                            uint64_t before_chat_seq,
                                                            uint32_t limit,
                                                            std::chrono::milliseconds timeout) {
  (void)process_pending_historical_key_bundles(timeout);
  teleneko::proto::track_a::SyncPageRequest req;
  req.set_chat_id(chat_id);
  req.set_before_chat_seq(before_chat_seq);
  req.set_limit(limit == 0 ? cfg_.page_size : limit);

  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackASyncRequest,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<SyncPageView>::failure(rpc.code, rpc.error);

  teleneko::proto::track_a::SyncPageResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<SyncPageView>::failure(ProtocolErrorCode::BadFrameHeader,
                                               "malformed SyncPageResponse");
  }

  SyncPageView view;
  view.chat_id = resp.chat_id();
  view.next_after_chat_seq = resp.next_after_chat_seq();
  view.earliest_chat_seq = resp.earliest_chat_seq();
  view.has_more = resp.has_more();
  view.effective_cutoff_ms = resp.effective_cutoff_ms();

  {
    std::vector<std::pair<std::string, std::string>> senders;
    senders.reserve(static_cast<size_t>(resp.items_size()));
    for (const auto& item : resp.items()) {
      if (!item.is_recalled() && !item.sender_device_id().empty()) {
        senders.emplace_back(item.sender_id(), item.sender_device_id());
      }
    }
    prefetch_sender_device_keys(senders, timeout);
  }

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (const auto& item : resp.items()) {
      auto decoded = decode_sync_item_locked(&item);
      view.items.push_back(decoded);
      (void)message_index_.upsert_message(std::move(decoded));
    }
  }
  notify_ui();
  return EngineResult<SyncPageView>::success(std::move(view));
}

EngineResult<SyncPageView> ClientAppEngine::sync_chat_incremental(
    const std::string& chat_id,
    uint64_t after_chat_seq,
    uint32_t limit,
    std::chrono::milliseconds timeout) {
  (void)process_pending_historical_key_bundles(timeout);
  teleneko::proto::track_a::SyncPageRequest req;
  req.set_chat_id(chat_id);
  req.set_after_chat_seq(after_chat_seq);
  req.set_limit(limit == 0 ? cfg_.page_size : limit);

  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackASyncRequest,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<SyncPageView>::failure(rpc.code, rpc.error);

  teleneko::proto::track_a::SyncPageResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<SyncPageView>::failure(ProtocolErrorCode::BadFrameHeader,
                                               "malformed SyncPageResponse");
  }

  SyncPageView view;
  view.chat_id = resp.chat_id();
  view.next_after_chat_seq = resp.next_after_chat_seq();
  view.earliest_chat_seq = resp.earliest_chat_seq();
  view.has_more = resp.has_more();
  view.effective_cutoff_ms = resp.effective_cutoff_ms();

  {
    std::vector<std::pair<std::string, std::string>> senders;
    senders.reserve(static_cast<size_t>(resp.items_size()));
    for (const auto& item : resp.items()) {
      if (!item.is_recalled() && !item.sender_device_id().empty()) {
        senders.emplace_back(item.sender_id(), item.sender_device_id());
      }
    }
    prefetch_sender_device_keys(senders, timeout);
  }

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (const auto& item : resp.items()) {
      auto decoded = decode_sync_item_locked(&item);
      chat_synced_seq_[chat_id] = std::max(chat_synced_seq_[chat_id], decoded.chat_seq);
      view.items.push_back(decoded);
      (void)message_index_.upsert_message(std::move(decoded));
    }
  }
  notify_ui();
  return EngineResult<SyncPageView>::success(std::move(view));
}

EngineResult<EmptyOk> ClientAppEngine::recall_message(const std::string& chat_id,
                                                      const std::string& target_message_id,
                                                      uint32_t reason_code,
                                                      std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::RecallMessageRequest req;
  req.set_chat_id(chat_id);
  req.set_target_message_id(target_message_id);
  req.set_reason_code(reason_code);

  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackARecallRequest,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  (void)message_index_.mark_recalled(chat_id, target_message_id);
  notify_ui();
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::toggle_reaction(const std::string& chat_id,
                                                       const std::string& message_id,
                                                       const std::string& emoji,
                                                       bool add,
                                                       std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::ToggleReactionRequest req;
  req.set_chat_id(chat_id);
  req.set_message_id(message_id);
  req.set_emoji(emoji);
  req.set_add(add);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAToggleReaction,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  std::string my_uid;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    my_uid = user_id_;
  }
  (void)message_index_.apply_reaction_update(chat_id, message_id, emoji, my_uid, add);
  notify_ui();
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::toggle_pin(const std::string& chat_id,
                                                  const std::string& message_id,
                                                  bool pinned,
                                                  std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::PinToggleRequest req;
  req.set_chat_id(chat_id);
  req.set_message_id(message_id);
  req.set_pinned(pinned);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAPinToggle,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  (void)refresh_chats(timeout);
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::mark_read(const std::string& chat_id,
                                                 uint64_t last_read_seq,
                                                 std::chrono::milliseconds timeout) {
  teleneko::proto::track_a::ReadCursorUpdateRequest req;
  req.set_chat_id(chat_id);
  req.set_last_read_seq(last_read_seq);
  const auto rpc = send_rpc_frame(FrameTrack::TrackA, FrameMsgType::TrackAReadCursorUpdate,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = chats_.find(chat_id);
    if (it != chats_.end()) {
      it->second.last_read_seq = std::max(it->second.last_read_seq, last_read_seq);
      if (it->second.last_read_seq >= it->second.latest_chat_seq) {
        it->second.unread_count = 0;
        it->second.unread_mention_count = 0;
      }
    }
  }
  notify_ui();
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<EmptyOk> ClientAppEngine::send_typing(const std::string& chat_id, bool is_typing) {
  teleneko::proto::track_a::TypingIndicatorEvent ev;
  ev.set_chat_id(chat_id);
  ev.set_is_typing(is_typing);
  CmdSendWireFrame cmd;
  cmd.track = FrameTrack::TrackA;
  cmd.msg_type = FrameMsgType::TrackATypingIndicator;
  cmd.payload = serialize_proto(ev);
  if (session_->submit(std::move(cmd)) == 0) {
    return EngineResult<EmptyOk>::failure(ProtocolErrorCode::InternalError,
                                          "failed to queue typing indicator");
  }
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<std::vector<UserSearchHit>> ClientAppEngine::search_users(
    const std::string& query,
    uint32_t limit,
    std::chrono::milliseconds timeout) {
  teleneko::proto::control::SearchUsersRequest req;
  req.set_query(query);
  req.set_limit(limit);
  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlSearchUsers,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<std::vector<UserSearchHit>>::failure(rpc.code, rpc.error);
  teleneko::proto::control::SearchUsersResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<std::vector<UserSearchHit>>::failure(ProtocolErrorCode::BadFrameHeader,
                                                             "malformed SearchUsersResponse");
  }
  std::vector<UserSearchHit> out;
  out.reserve(static_cast<size_t>(resp.users_size()));
  for (const auto& u : resp.users()) {
    out.push_back(UserSearchHit{u.user_id(), u.username(), u.display_name(), u.avatar_sha256()});
  }
  return EngineResult<std::vector<UserSearchHit>>::success(std::move(out));
}

EngineResult<UserProfileView> ClientAppEngine::get_profile(const std::string& user_id,
                                                           const std::string& username,
                                                           std::chrono::milliseconds timeout) {
  teleneko::proto::control::UserProfileGetRequest req;
  req.set_user_id(user_id);
  req.set_username(username);
  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlGetProfile,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<UserProfileView>::failure(rpc.code, rpc.error);
  teleneko::proto::control::UserProfilePayload resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<UserProfileView>::failure(ProtocolErrorCode::BadFrameHeader,
                                                  "malformed UserProfilePayload");
  }
  return EngineResult<UserProfileView>::success(UserProfileView{
      resp.user_id(), resp.username(), resp.display_name(), resp.avatar_sha256(), resp.bio(),
      resp.gpg_key_fingerprint(), resp.gpg_public_key_armored(),
      resp.dm_policy().empty() ? "everyone" : resp.dm_policy()});
}

EngineResult<UserProfileView> ClientAppEngine::update_profile(
    const std::string& display_name,
    const std::string& avatar_sha256,
    const std::string& bio,
    const std::string& gpg_key_fingerprint,
    const std::string& gpg_public_key_armored,
    std::chrono::milliseconds timeout,
    const std::string& dm_policy) {
  teleneko::proto::control::UserProfileUpdateRequest req;
  req.set_display_name(display_name);
  req.set_avatar_sha256(avatar_sha256);
  req.set_bio(bio);
  req.set_gpg_key_fingerprint(gpg_key_fingerprint);
  req.set_gpg_public_key_armored(gpg_public_key_armored);
  req.set_dm_policy(dm_policy);
  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlUpdateProfile,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<UserProfileView>::failure(rpc.code, rpc.error);
  teleneko::proto::control::UserProfilePayload resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<UserProfileView>::failure(ProtocolErrorCode::BadFrameHeader,
                                                  "malformed UserProfilePayload");
  }
  return EngineResult<UserProfileView>::success(UserProfileView{
      resp.user_id(), resp.username(), resp.display_name(), resp.avatar_sha256(), resp.bio(),
      resp.gpg_key_fingerprint(), resp.gpg_public_key_armored(),
      resp.dm_policy().empty() ? "everyone" : resp.dm_policy()});
}

EngineResult<UserProfileView> ClientAppEngine::set_dm_policy(
    const std::string& dm_policy,
    std::chrono::milliseconds timeout) {
  const std::string self_id = snapshot().user_id;
  if (self_id.empty()) {
    return EngineResult<UserProfileView>::failure(ProtocolErrorCode::Forbidden,
                                                  "not authenticated");
  }
  auto cur = get_profile(self_id, "", timeout);
  if (!cur.ok) {
    return cur;
  }
  return update_profile(cur.value->display_name, cur.value->avatar_sha256, cur.value->bio,
                        cur.value->gpg_key_fingerprint, cur.value->gpg_public_key_armored,
                        timeout, dm_policy);
}

EngineResult<EmptyOk> ClientAppEngine::update_presence(const std::string& status,
                                                       std::chrono::milliseconds timeout) {
  teleneko::proto::control::PresenceUpdateRequest req;
  req.set_status(status);
  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlPresenceUpdate,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<EmptyOk>::failure(rpc.code, rpc.error);
  return EngineResult<EmptyOk>::success(EmptyOk{});
}

EngineResult<std::unordered_map<std::string, std::string>> ClientAppEngine::query_presence(
    const std::vector<std::string>& user_ids,
    std::chrono::milliseconds timeout) {
  teleneko::proto::control::PresenceQueryRequest req;
  for (const auto& uid : user_ids) {
    req.add_user_ids(uid);
  }
  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlPresenceQuery,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) {
    return EngineResult<std::unordered_map<std::string, std::string>>::failure(rpc.code, rpc.error);
  }
  teleneko::proto::control::PresenceQueryResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<std::unordered_map<std::string, std::string>>::failure(
        ProtocolErrorCode::BadFrameHeader, "malformed PresenceQueryResponse");
  }
  std::unordered_map<std::string, std::string> out;
  for (const auto& item : resp.items()) {
    out[item.user_id()] = item.status();
  }
  return EngineResult<std::unordered_map<std::string, std::string>>::success(std::move(out));
}

EngineResult<std::vector<std::string>> ClientAppEngine::block_user(
    const std::string& action,
    const std::string& target_user_id,
    std::chrono::milliseconds timeout) {
  teleneko::proto::control::BlockUserRequest req;
  req.set_action(action);
  req.set_target_user_id(target_user_id);
  const auto rpc = send_rpc_frame(FrameTrack::Control, FrameMsgType::ControlBlockUser,
                                  serialize_proto(req), timeout);
  if (!rpc.ok) return EngineResult<std::vector<std::string>>::failure(rpc.code, rpc.error);
  teleneko::proto::control::BlockUserResponse resp;
  if (!parse_proto(rpc.value->payload, resp)) {
    return EngineResult<std::vector<std::string>>::failure(ProtocolErrorCode::BadFrameHeader,
                                                           "malformed BlockUserResponse");
  }
  std::vector<std::string> out;
  out.reserve(static_cast<size_t>(resp.blocked_user_ids_size()));
  for (const auto& uid : resp.blocked_user_ids()) {
    out.push_back(uid);
  }
  return EngineResult<std::vector<std::string>>::success(std::move(out));
}

ClientUiSnapshot ClientAppEngine::snapshot() const {
  ClientUiSnapshot snap;
  const int64_t now_ms = now_utc_ms();
  std::lock_guard<std::mutex> lock(state_mutex_);
  snap.connected = connected_;
  snap.authenticated = authenticated_;
  snap.is_guest = is_guest_;
  snap.user_id = user_id_;
  snap.username = username_;
  snap.device_id = device_id_;
  snap.device_name = device_name_;
  snap.audit_policy_mode = active_audit_policy_.mode;
  snap.active_audit_key_version = active_audit_key_version_;
  snap.audit_policy_pin_ok = audit_policy_pin_ok_;
  snap.audit_policy_changed_warning = audit_policy_changed_warning_;
  snap.unknown_new_device_warning = !untrusted_peer_devices_.empty();
  snap.reconnect_recovery_count = reconnect_recovery_count_;
  snap.last_status_message = last_status_message_;

  // Sort chats by most recent activity (`latest_chat_seq` desc, tie-break by `chat_id`)
  // and prune expired typing indicators before returning the immutable UI snapshot.
  snap.chats.reserve(chats_.size());
  for (const auto& [cid, view] : chats_) {
    snap.chats.push_back(view);
  }
  std::sort(snap.chats.begin(), snap.chats.end(),
            [](const ChatSummaryView& a, const ChatSummaryView& b) {
              if (a.latest_chat_seq != b.latest_chat_seq) {
                return a.latest_chat_seq > b.latest_chat_seq;
              }
              return a.chat_id < b.chat_id;
            });

  for (const auto& [cid, senders] : typing_state_) {
    std::vector<std::string> active;
    for (const auto& [sid, exp_ms] : senders) {
      if (exp_ms > now_ms) active.push_back(sid);
    }
    if (!active.empty()) {
      snap.typing_users[cid] = std::move(active);
    }
  }

  for (const auto& [sid, entry] : track_b_sessions_) {
    TrackBSessionSummaryView sv;
    sv.session_id = entry.session_id;
    sv.peer_user_id = entry.peer_user_id;
    sv.peer_device_id = entry.peer_device_id;
    sv.is_initiator = entry.is_initiator;
    sv.active = !entry.ratchet.is_wiped();
    sv.pending_accept = false;
    sv.unread_volatile_count = entry.unread_notices.size();
    snap.track_b_sessions.push_back(std::move(sv));
    for (const auto& n : entry.unread_notices) {
      snap.track_b_unread_notices.push_back(n);
    }
    for (const auto& [stream_id, media] : entry.completed_media) {
      snap.track_b_unread_media.push_back(TrackBVolatileMediaNotice{
          entry.session_id, stream_id, media.plaintext.size(), media.burn_after_read_sec,
          media.received_at_ms});
    }
    for (const auto& ack : entry.burn_acks) {
      snap.track_b_burn_acks.push_back(ack);
    }
  }
  for (const auto& [sid, offer] : track_b_incoming_offers_) {
    TrackBSessionSummaryView sv;
    sv.session_id = offer.session_id;
    sv.peer_user_id = offer.initiator_user_id;
    sv.peer_device_id = offer.initiator_device_id;
    sv.is_initiator = false;
    sv.active = false;
    sv.pending_accept = true;
    snap.track_b_sessions.push_back(std::move(sv));
  }
  for (const auto& [sid, offer] : track_b_pending_offers_) {
    TrackBSessionSummaryView sv;
    sv.session_id = offer.session_id;
    sv.peer_user_id = offer.peer_user_id;
    sv.peer_device_id = offer.peer_device_id;
    sv.is_initiator = true;
    sv.active = false;
    sv.pending_accept = false;
    snap.track_b_sessions.push_back(std::move(sv));
  }
  return snap;
}

std::vector<storage::CachedTrackAMessage> ClientAppEngine::get_chat_messages(
    std::string_view chat_id) const {
  return message_index_.list_chat_messages(chat_id);
}

std::vector<storage::CachedTrackAMessage> ClientAppEngine::search_local_messages(
    std::string_view query,
    std::optional<std::string_view> chat_id_filter,
    size_t limit) const {
  return message_index_.search(query, chat_id_filter, limit);
}

bool ClientAppEngine::set_draft(std::string_view chat_id, std::string text) {
  return message_index_.set_draft(chat_id, std::move(text));
}

std::string ClientAppEngine::get_draft(std::string_view chat_id) const {
  return message_index_.get_draft(chat_id);
}

void ClientAppEngine::on_session_event(const ClientEvent& ev) {
  if (std::holds_alternative<EvtConnected>(ev)) {
    bool should_recover = false;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      connected_ = true;
      last_status_message_ = "connected";
      should_recover = has_authenticated_once_ && stored_creds_.valid && !authenticated_;
    }
    {
      std::lock_guard<std::mutex> lock(connect_mutex_);
      connect_failed_ = false;
      connect_error_.clear();
    }
    connect_cv_.notify_all();
    notify_ui();
    if (should_recover) {
      trigger_reconnect_recovery();
    }
  } else if (const auto* disc = std::get_if<EvtDisconnected>(&ev)) {
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      connected_ = false;
      authenticated_ = false;
      // Track B is strictly online-only: zeroize all active sessions & handshakes on disconnect.
      for (auto& [sid, entry] : track_b_sessions_) {
        entry.ratchet.emergency_shutdown_wipe();
        entry.unread_notices.clear();
        entry.burn_acks.clear();
        for (auto& [mid, st] : entry.pending_media_streams) {
          st.stream_key.wipe();
          if (!st.assembled.empty()) sodium_memzero(st.assembled.data(), st.assembled.size());
        }
        entry.pending_media_streams.clear();
        for (auto& [mid, cm] : entry.completed_media) {
          cm.plaintext.wipe();
        }
        entry.completed_media.clear();
      }
      track_b_sessions_.clear();
      track_b_pending_offers_.clear();
      track_b_incoming_offers_.clear();
      last_status_message_ = "disconnected: " + disc->reason;
    }
    {
      std::lock_guard<std::mutex> lock(connect_mutex_);
      connect_failed_ = true;
      connect_error_ = disc->reason;
    }
    connect_cv_.notify_all();
    fail_all_pending_rpcs(ProtocolErrorCode::InternalError, "disconnected: " + disc->reason);
    notify_ui();
  } else if (const auto* resp = std::get_if<EvtResponseFrame>(&ev)) {
    std::shared_ptr<PendingRpc> pending;
    {
      std::lock_guard<std::mutex> lock(rpc_mutex_);
      auto it = pending_rpcs_.find(resp->request_id);
      if (it != pending_rpcs_.end()) {
        pending = std::move(it->second);
        pending_rpcs_.erase(it);
      }
    }
    if (pending) {
      pending->promise.set_value(EngineResult<EvtResponseFrame>::success(*resp));
    }
  } else if (const auto* err = std::get_if<EvtProtocolError>(&ev)) {
    std::shared_ptr<PendingRpc> pending;
    {
      std::lock_guard<std::mutex> lock(rpc_mutex_);
      auto it = pending_rpcs_.find(err->request_id);
      if (it != pending_rpcs_.end()) {
        pending = std::move(it->second);
        pending_rpcs_.erase(it);
      }
    }
    if (pending) {
      pending->promise.set_value(EngineResult<EvtResponseFrame>::failure(err->code, err->message));
    } else {
      {
        std::lock_guard<std::mutex> lock(state_mutex_);
        last_status_message_ = "protocol error: " + err->message;
      }
      notify_ui();
    }
  } else if (const auto* push = std::get_if<EvtServerPushFrame>(&ev)) {
    handle_server_push(*push);
  }
}

void ClientAppEngine::handle_server_push(const EvtServerPushFrame& push) {
  if (push.track == FrameTrack::TrackA && push.msg_type == FrameMsgType::TrackAMessagePush) {
    teleneko::proto::track_a::SyncMessageItem item;
    if (!parse_proto(push.payload, item)) return;

    storage::CachedTrackAMessage decoded;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      decoded = decode_sync_item_locked(&item);
      chat_synced_seq_[decoded.chat_id] =
          std::max(chat_synced_seq_[decoded.chat_id], decoded.chat_seq);
      auto it = chats_.find(decoded.chat_id);
      if (it != chats_.end()) {
        it->second.latest_chat_seq = std::max(it->second.latest_chat_seq, decoded.chat_seq);
        if (decoded.sender_id != user_id_) {
          ++it->second.unread_count;
          const bool mentioned_me =
              decoded.mention_all ||
              std::find(decoded.mentioned_principal_ids.begin(),
                        decoded.mentioned_principal_ids.end(),
                        user_id_) != decoded.mentioned_principal_ids.end();
          if (mentioned_me) {
            ++it->second.unread_mention_count;
          }
        }
      }
    }
    (void)message_index_.upsert_message(std::move(decoded));
    notify_ui();
  } else if (push.track == FrameTrack::TrackA &&
             push.msg_type == FrameMsgType::TrackARecallTombstone) {
    teleneko::proto::track_a::RecallTombstoneEvent ev;
    if (!parse_proto(push.payload, ev)) return;
    (void)message_index_.mark_recalled(ev.chat_id(), ev.target_message_id());
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      auto it = chats_.find(ev.chat_id());
      if (it != chats_.end()) {
        auto& pins = it->second.pinned_message_ids;
        pins.erase(std::remove(pins.begin(), pins.end(), ev.target_message_id()), pins.end());
      }
    }
    notify_ui();
  } else if (push.track == FrameTrack::TrackA &&
             push.msg_type == FrameMsgType::TrackAReactionPush) {
    teleneko::proto::track_a::ReactionEventPush ev;
    if (!parse_proto(push.payload, ev)) return;
    (void)message_index_.apply_reaction_update(ev.chat_id(), ev.message_id(), ev.emoji(),
                                               ev.principal_id(), ev.added());
    notify_ui();
  } else if (push.track == FrameTrack::TrackA &&
             push.msg_type == FrameMsgType::TrackATypingIndicator) {
    teleneko::proto::track_a::TypingIndicatorEvent ev;
    if (!parse_proto(push.payload, ev)) return;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      if (ev.is_typing()) {
        typing_state_[ev.chat_id()][ev.sender_id()] = now_utc_ms() + 6000LL;
      } else {
        auto it = typing_state_.find(ev.chat_id());
        if (it != typing_state_.end()) {
          it->second.erase(ev.sender_id());
        }
      }
    }
    notify_ui();
  } else if (push.track == FrameTrack::TrackA &&
             push.msg_type == FrameMsgType::TrackAReadCursorUpdate) {
    teleneko::proto::track_a::ReadCursorUpdateRequest ev;
    if (!parse_proto(push.payload, ev)) return;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      auto it = chats_.find(ev.chat_id());
      if (it != chats_.end()) {
        it->second.last_read_seq = std::max(it->second.last_read_seq, ev.last_read_seq());
        if (it->second.last_read_seq >= it->second.latest_chat_seq) {
          it->second.unread_count = 0;
          it->second.unread_mention_count = 0;
        }
      }
    }
    notify_ui();
  } else if (push.track == FrameTrack::TrackA &&
             push.msg_type == FrameMsgType::TrackAEpochRotate) {
    teleneko::proto::track_a::EpochRotateEvent ev;
    if (!parse_proto(push.payload, ev)) return;
    bool was_kicked = false;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      if (!ev.kicked_principal_id().empty() && ev.kicked_principal_id() == user_id_) {
        // BD-9: Kicked from chat — immediately purge local epoch keys, drafts, and cache.
        purge_chat_local_state_locked(ev.chat_id());
        last_status_message_ = "removed from chat " + ev.chat_id();
        was_kicked = true;
      } else {
        auto it = chats_.find(ev.chat_id());
        if (it != chats_.end()) {
          it->second.current_epoch = std::max(it->second.current_epoch, ev.new_epoch());
          it->second.has_epoch_key =
              lookup_epoch_key_locked(ev.chat_id(), it->second.current_epoch).has_value();
        }
        last_status_message_ = "epoch rotated for " + ev.chat_id();
      }
    }
    if (was_kicked) {
      message_index_.purge_chat(ev.chat_id());
    }
    notify_ui();
  } else if (push.track == FrameTrack::TrackA &&
             push.msg_type == FrameMsgType::TrackAArchiveChat) {
    teleneko::proto::track_a::ArchiveChatResponse ev;
    if (!parse_proto(push.payload, ev)) return;
    {
      // BD-9: Soft-archive marks chat read-only while strictly retaining local cache & K_epoch.
      std::lock_guard<std::mutex> lock(state_mutex_);
      auto it = chats_.find(ev.chat_id());
      if (it != chats_.end()) {
        it->second.status = ev.status().empty() ? "archived" : ev.status();
        it->second.is_archived = (it->second.status == "archived");
        it->second.archived_at_ms = ev.archived_at_ms();
      }
      last_status_message_ = (ev.status() == "archived")
                                 ? ("chat archived (read-only): " + ev.chat_id())
                                 : ("chat unarchived: " + ev.chat_id());
    }
    notify_ui();
  } else if (push.track == FrameTrack::Control &&
             push.msg_type == FrameMsgType::ControlSyncHistoricalKeys) {
    // KEY-3: Same-account E2EE historical K_epoch transfer relayed blindly by server.
    teleneko::proto::control::SyncHistoricalKeysPayload ev;
    if (!parse_proto(push.payload, ev) || ev.sender_device_id().empty() ||
        ev.sealed_bundle().empty()) {
      return;
    }
    const std::vector<uint8_t> bundle(ev.sealed_bundle().begin(), ev.sealed_bundle().end());
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      const auto kit = known_device_sign_pubs_.find(user_id_ + ":" + ev.sender_device_id());
      if (kit != known_device_sign_pubs_.end() && device_keys_initialized_ && !user_id_.empty() &&
          !device_id_.empty()) {
        SecureByteBuffer dh_sk(device_dh_secret_.size());
        std::memcpy(dh_sk.data(), device_dh_secret_.data(), device_dh_secret_.size());
        const auto opened = EpochKeyDistributor::open_historical_keys_for_device(
            user_id_, device_id_, dh_sk, kit->second, bundle);
        if (opened.has_value()) {
          for (const auto& entry : opened->entries) {
            chat_epoch_keys_[entry.chat_id][entry.epoch] = entry.epoch_key;
          }
          last_status_message_ = "imported historical epoch keys from " + ev.sender_device_id();
        }
      } else {
        // Queue until sender device pubkey can be fetched off the Asio event thread.
        pending_historical_key_bundles_.push_back(
            PendingHistoricalKeyBundle{ev.sender_device_id(), bundle});
      }
    }
    notify_ui();
  } else if (push.track == FrameTrack::TrackA &&
             push.msg_type == FrameMsgType::TrackAPinToggle) {
    teleneko::proto::track_a::PinToggleRequest ev;
    if (!parse_proto(push.payload, ev)) return;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      auto it = chats_.find(ev.chat_id());
      if (it != chats_.end()) {
        auto& pins = it->second.pinned_message_ids;
        if (ev.pinned()) {
          if (std::find(pins.begin(), pins.end(), ev.message_id()) == pins.end()) {
            pins.push_back(ev.message_id());
          }
        } else {
          pins.erase(std::remove(pins.begin(), pins.end(), ev.message_id()), pins.end());
        }
      }
    }
    notify_ui();
  } else if (push.track == FrameTrack::TrackA &&
             push.msg_type == FrameMsgType::TrackAAnnouncementSet) {
    teleneko::proto::track_a::AnnouncementSetRequest ev;
    if (!parse_proto(push.payload, ev)) return;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      auto it = chats_.find(ev.chat_id());
      if (it != chats_.end()) {
        it->second.latest_announcement_id = ev.announcement_id();
        it->second.latest_announcement_blob.assign(ev.announcement_blob().begin(),
                                                   ev.announcement_blob().end());
        it->second.latest_announcement_sig.assign(ev.announcement_sig().begin(),
                                                  ev.announcement_sig().end());
      }
    }
    notify_ui();
  } else if (push.track == FrameTrack::TrackA &&
             push.msg_type == FrameMsgType::TrackARenameChat) {
    teleneko::proto::track_a::RenameChatResponse ev;
    if (!parse_proto(push.payload, ev)) return;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      auto it = chats_.find(ev.chat_id());
      if (it != chats_.end()) {
        it->second.title = ev.new_title();
      }
    }
    notify_ui();
  } else if (push.track == FrameTrack::TrackA &&
             push.msg_type == FrameMsgType::TrackATransferOwnership) {
    teleneko::proto::track_a::TransferOwnershipResponse ev;
    if (!parse_proto(push.payload, ev)) return;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      auto it = chats_.find(ev.chat_id());
      if (it != chats_.end()) {
        if (user_id_ == ev.new_owner_id()) {
          it->second.my_role = "owner";
        } else if (user_id_ == ev.previous_owner_id()) {
          it->second.my_role = "admin";
        }
      }
    }
    notify_ui();
  } else if (push.track == FrameTrack::TrackB) {
    handle_track_b_push(push);
  }
}

void ClientAppEngine::trigger_reconnect_recovery() {
  // Offload blocking resume-token re-authentication and incremental sync onto a
  // dedicated background worker thread so the Asio event callback thread never blocks
  // waiting on its own RPC futures.
  if (shutting_down_.load(std::memory_order_acquire)) return;
  if (recovery_in_progress_.exchange(true)) return;

  std::lock_guard<std::mutex> rlock(recovery_mutex_);
  if (recovery_thread_.joinable()) {
    recovery_thread_.join();
  }
  recovery_thread_ = std::thread([this]() {
    struct Guard {
      std::atomic<bool>& flag;
      ~Guard() { flag.store(false, std::memory_order_release); }
    } guard{recovery_in_progress_};

    if (shutting_down_.load(std::memory_order_acquire)) return;

    StoredCredentials creds;
    std::vector<std::pair<std::string, uint64_t>> sync_targets;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      if (!stored_creds_.valid) return;
      creds = stored_creds_;
      for (const auto& [cid, seq] : chat_synced_seq_) {
        sync_targets.emplace_back(cid, seq);
      }
    }

    const auto auth =
        login_with_resume_token(creds.username, creds.resume_token, creds.device_name);
    wipe_string(creds.resume_token);
    if (!auth.ok || shutting_down_.load(std::memory_order_acquire)) return;

    (void)refresh_chats();
    for (const auto& [cid, last_seq] : sync_targets) {
      if (shutting_down_.load(std::memory_order_acquire)) return;
      (void)sync_chat_incremental(cid, last_seq);
    }

    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      ++reconnect_recovery_count_;
      last_status_message_ = "reconnected and synced";
    }
    notify_ui();
  });
}

}  // namespace teleneko::client::session

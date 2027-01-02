/**
 * @file ram_only_frame_forwarder.cpp
 * @brief Implementation of the RAM-only 1:1 device-bound Track B (`s_<uuidv7>`) frame forwarder.
 *
 * Architectural & Security Guarantees:
 * - Zero disk/DB persistence: compiled inside `teleneko_server_track_b` with no SQL/CAS links.
 * - Strict 1:1 device binding: a Track B session (`s_<uuidv7>`) binds exactly two distinct
 *   online registered-user devices (`u_*` + `d_*`); guests (`g_*`) are unconditionally rejected.
 * - Bounded RAM backpressure: enforces `max_total_sessions`, `max_sessions_per_endpoint`,
 *   `max_queued_frames_per_endpoint`, and `max_queued_bytes_per_endpoint`; never queues for
 *   offline peers (`TrackBPeerOffline`).
 * - Deterministic memory zeroization: every rejected, dropped, disconnected, or shutdown-wiped
 *   payload buffer is overwritten via `shared::crypto::wipe_memory()` (`sodium_memzero`).
 */
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"

#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "track_b_frames.pb.h"

namespace teleneko::server::track_b {

using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;
using shared::protocol::FrameMsgType;
using shared::protocol::ProtocolErrorCode;

namespace {

// Validates that an endpoint pairs a registered user (u_*) with a valid device (d_*).
bool is_valid_registered_device(const DeviceEndpointKey& ep) noexcept {
  return PrefixedUuidV7::parse_expecting(ep.user_id, EntityPrefix::User).has_value() &&
         PrefixedUuidV7::parse_expecting(ep.device_id, EntityPrefix::Device).has_value();
}

}  // namespace

RamOnlyFrameForwarder::RamOnlyFrameForwarder(Limits limits) : limits_(limits) {}

RamOnlyFrameForwarder::~RamOnlyFrameForwarder() {
  // Zeroize all remaining buffered ciphertext payloads before releasing heap allocations.
  std::lock_guard<std::mutex> lock(mutex_);
  for (auto& [_, state] : online_devices_) {
    wipe_queue(state.queue);
    state.queued_bytes = 0;
  }
  online_devices_.clear();
  sessions_.clear();
}

void RamOnlyFrameForwarder::wipe_queue(std::deque<RamOnlyQueuedFrame>& q) noexcept {
  // Explicitly scrub every frame payload via libsodium `sodium_memzero` so freed heap
  // pages cannot retain Track B Double-Ratchet ciphertext or control bytes.
  for (auto& f : q) {
    if (!f.payload.empty()) {
      shared::crypto::wipe_memory(f.payload.data(), f.payload.size());
      f.payload.clear();
    }
  }
  q.clear();
}

ProtocolErrorCode RamOnlyFrameForwarder::register_online_device(
    const DeviceEndpointKey& endpoint,
    FrameDeliveryCallback delivery_cb) {
  // Guests (g_*) are strictly barred from Track B secret sessions at every entry point.
  if (PrefixedUuidV7::parse_expecting(endpoint.user_id, EntityPrefix::Guest).has_value()) {
    return ProtocolErrorCode::TrackBGuestForbidden;
  }
  if (!is_valid_registered_device(endpoint)) {
    return ProtocolErrorCode::InvalidIdentifier;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  if (auto it = online_devices_.find(endpoint); it != online_devices_.end()) {
    // Re-registration preserves active session count while wiping stale queued frames.
    wipe_queue(it->second.queue);
    it->second.queued_bytes = 0;
    it->second.delivery_cb = std::move(delivery_cb);
  } else {
    OnlineEndpointState state;
    state.delivery_cb = std::move(delivery_cb);
    online_devices_.emplace(endpoint, std::move(state));
  }
  return ProtocolErrorCode::Ok;
}

void RamOnlyFrameForwarder::unregister_online_device(const DeviceEndpointKey& endpoint) noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  // Wipe and discard any buffered frames targeting the disconnecting device.
  if (auto it = online_devices_.find(endpoint); it != online_devices_.end()) {
    wipe_queue(it->second.queue);
    online_devices_.erase(it);
  }
  // Tear down any bound Track B sessions involving this disconnected device and
  // release the surviving peer's active_sessions quota slot. Track B sessions do not
  // survive disconnect and must be re-established fresh when both peers are online.
  for (auto it = sessions_.begin(); it != sessions_.end();) {
    if (it->second.endpoint_a == endpoint || it->second.endpoint_b == endpoint) {
      const DeviceEndpointKey& peer =
          (it->second.endpoint_a == endpoint) ? it->second.endpoint_b : it->second.endpoint_a;
      if (auto pit = online_devices_.find(peer);
          pit != online_devices_.end() && pit->second.active_sessions > 0) {
        --pit->second.active_sessions;
      }
      it = sessions_.erase(it);
    } else {
      ++it;
    }
  }
}

ProtocolErrorCode RamOnlyFrameForwarder::bind_session(std::string_view session_id,
                                                      const DeviceEndpointKey& endpoint_a,
                                                      const DeviceEndpointKey& endpoint_b) {
  // Enforce Track B namespace (`s_<uuidv7>`), reject guests, and forbid self-loopback sessions.
  if (!PrefixedUuidV7::parse_expecting(session_id, EntityPrefix::SecretB).has_value()) {
    return ProtocolErrorCode::TrackViolation;
  }
  if (PrefixedUuidV7::parse_expecting(endpoint_a.user_id, EntityPrefix::Guest).has_value() ||
      PrefixedUuidV7::parse_expecting(endpoint_b.user_id, EntityPrefix::Guest).has_value()) {
    return ProtocolErrorCode::TrackBGuestForbidden;
  }
  if (!is_valid_registered_device(endpoint_a) || !is_valid_registered_device(endpoint_b)) {
    return ProtocolErrorCode::InvalidIdentifier;
  }
  if (endpoint_a == endpoint_b) {
    return ProtocolErrorCode::Forbidden;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  // Strict online-only invariant: BOTH bound devices must be online right now.
  auto it_a = online_devices_.find(endpoint_a);
  auto it_b = online_devices_.find(endpoint_b);
  if (it_a == online_devices_.end() || it_b == online_devices_.end()) {
    return ProtocolErrorCode::TrackBPeerOffline;
  }

  // Reject duplicate session IDs so an active 1:1 binding cannot be hijacked or rebound.
  const std::string key(session_id);
  if (sessions_.find(key) != sessions_.end()) {
    return ProtocolErrorCode::Forbidden;
  }
  // Enforce bounded RAM session caps to prevent unbounded sessions_ map exhaustion.
  if (sessions_.size() >= limits_.max_total_sessions ||
      it_a->second.active_sessions >= limits_.max_sessions_per_endpoint ||
      it_b->second.active_sessions >= limits_.max_sessions_per_endpoint) {
    return ProtocolErrorCode::TrackBBackpressureFull;
  }
  sessions_.emplace(key, BoundSession{endpoint_a, endpoint_b});
  ++it_a->second.active_sessions;
  ++it_b->second.active_sessions;
  return ProtocolErrorCode::Ok;
}

ProtocolErrorCode RamOnlyFrameForwarder::forward_frame(std::string_view session_id,
                                                       const DeviceEndpointKey& sender,
                                                       FrameMsgType msg_type,
                                                       std::vector<uint8_t> payload) {
  // Reject non-Track-B session IDs or mismatched track message types, scrubbing payload first.
  if (!PrefixedUuidV7::parse_expecting(session_id, EntityPrefix::SecretB).has_value() ||
      !shared::protocol::is_msg_type_valid_for_track(shared::protocol::FrameTrack::TrackB,
                                                     msg_type)) {
    shared::crypto::wipe_memory(payload.data(), payload.size());
    return ProtocolErrorCode::TrackViolation;
  }

  FrameDeliveryCallback cb_copy;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto sit = sessions_.find(std::string(session_id));
    if (sit == sessions_.end()) {
      shared::crypto::wipe_memory(payload.data(), payload.size());
      return ProtocolErrorCode::NotFound;
    }

    // Strict device-binding check: only the exact two bound devices may transmit.
    const DeviceEndpointKey* peer = nullptr;
    if (sit->second.endpoint_a == sender) {
      peer = &sit->second.endpoint_b;
    } else if (sit->second.endpoint_b == sender) {
      peer = &sit->second.endpoint_a;
    } else {
      shared::crypto::wipe_memory(payload.data(), payload.size());
      return ProtocolErrorCode::Forbidden;
    }

    auto pit = online_devices_.find(*peer);
    if (pit == online_devices_.end()) {
      // Peer went offline: reject immediately, NEVER queue for offline delivery.
      shared::crypto::wipe_memory(payload.data(), payload.size());
      return ProtocolErrorCode::TrackBPeerOffline;
    }

    auto& state = pit->second;
    if (state.delivery_cb) {
      cb_copy = state.delivery_cb;
    } else {
      // Bounded RAM-only queue check: drop/reject on backpressure overflow.
      if (state.queue.size() >= limits_.max_queued_frames_per_endpoint ||
          state.queued_bytes + payload.size() > limits_.max_queued_bytes_per_endpoint) {
        shared::crypto::wipe_memory(payload.data(), payload.size());
        return ProtocolErrorCode::TrackBBackpressureFull;
      }
      state.queued_bytes += payload.size();
      state.queue.push_back(RamOnlyQueuedFrame{msg_type, std::move(payload)});
      return ProtocolErrorCode::Ok;
    }
  }

  // Invoke peer delivery callback outside mutex_ to avoid lock inversion with Asio strands.
  if (cb_copy) {
    cb_copy(msg_type, payload);
  }
  return ProtocolErrorCode::Ok;
}

std::optional<RamOnlyQueuedFrame> RamOnlyFrameForwarder::pop_queued_frame(
    const DeviceEndpointKey& endpoint) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = online_devices_.find(endpoint);
  if (it == online_devices_.end() || it->second.queue.empty()) {
    return std::nullopt;
  }
  auto frame = std::move(it->second.queue.front());
  it->second.queue.pop_front();
  it->second.queued_bytes =
      (it->second.queued_bytes >= frame.payload.size())
          ? (it->second.queued_bytes - frame.payload.size())
          : 0;
  return frame;
}

void RamOnlyFrameForwarder::broadcast_shutdown_wipe(int64_t server_time_ms,
                                                    std::string_view reason) noexcept {
  // Serialize a single `ShutdownWipeBroadcast` protobuf advising every connected client
  // to zeroize ephemeral Track B Double-Ratchet session state immediately.
  teleneko::proto::track_b::ShutdownWipeBroadcast msg;
  msg.set_server_time_ms(server_time_ms);
  msg.set_reason(std::string(reason));
  std::string wire;
  msg.SerializeToString(&wire);
  std::vector<uint8_t> bytes(wire.begin(), wire.end());

  // Snapshot callbacks and wipe all RAM state under mutex_, then broadcast outside the lock
  // so downstream Asio socket writes cannot deadlock against forwarder mutex acquisition.
  std::vector<FrameDeliveryCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& [_, state] : online_devices_) {
      wipe_queue(state.queue);
      state.queued_bytes = 0;
      if (state.delivery_cb) {
        callbacks.push_back(state.delivery_cb);
      }
    }
    online_devices_.clear();
    sessions_.clear();
  }

  for (const auto& cb : callbacks) {
    cb(FrameMsgType::TrackBShutdownWipe, bytes);
  }
}

size_t RamOnlyFrameForwarder::active_session_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return sessions_.size();
}

}  // namespace teleneko::server::track_b

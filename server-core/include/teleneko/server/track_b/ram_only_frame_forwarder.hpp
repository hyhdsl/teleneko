#pragma once

#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "teleneko/shared/protocol/frame_track_and_type.hpp"
#include "teleneko/shared/protocol/protocol_error_code.hpp"

namespace teleneko::server::track_b {

struct DeviceEndpointKey {
  std::string user_id;    // u_<uuidv7> (guests g_* strictly forbidden)
  std::string device_id;  // d_<uuidv7>

  bool operator==(const DeviceEndpointKey& o) const noexcept = default;
};

struct DeviceEndpointKeyHash {
  size_t operator()(const DeviceEndpointKey& k) const noexcept {
    return std::hash<std::string>{}(k.user_id) ^ (std::hash<std::string>{}(k.device_id) << 1U);
  }
};

struct RamOnlyQueuedFrame {
  shared::protocol::FrameMsgType msg_type;
  std::vector<uint8_t> payload;
};

// Track B (s_<uuidv7>) RAM-only 1:1 device-bound online forwarder.
// Zero database tables, zero disk I/O, zero content logs.
// Bounded in-memory queue per online endpoint; rejects offline peers and full queues immediately.
class RamOnlyFrameForwarder {
 public:
  struct Limits {
    size_t max_queued_frames_per_endpoint = 64;
    size_t max_queued_bytes_per_endpoint = 4U * 1024U * 1024U;
  };

  using FrameDeliveryCallback =
      std::function<void(shared::protocol::FrameMsgType, std::vector<uint8_t>)>;

  explicit RamOnlyFrameForwarder(Limits limits);
  RamOnlyFrameForwarder() : RamOnlyFrameForwarder(Limits{}) {}
  ~RamOnlyFrameForwarder();

  // Registers an authenticated registered-user device as online.
  shared::protocol::ProtocolErrorCode register_online_device(
      const DeviceEndpointKey& endpoint,
      FrameDeliveryCallback delivery_cb);

  // Unregisters a disconnected device and immediately wipes all queued frames & bound sessions.
  void unregister_online_device(const DeviceEndpointKey& endpoint) noexcept;

  // Binds a strict 1:1 Track B session (s_<uuidv7>) to two online registered-user devices.
  shared::protocol::ProtocolErrorCode bind_session(
      std::string_view session_id,
      const DeviceEndpointKey& endpoint_a,
      const DeviceEndpointKey& endpoint_b);

  // Forwards a Track B frame to the bound peer device.
  // Fails with TrackBPeerOffline if peer is offline, Forbidden if sender is not bound,
  // or TrackBBackpressureFull if peer's bounded RAM queue is full.
  shared::protocol::ProtocolErrorCode forward_frame(
      std::string_view session_id,
      const DeviceEndpointKey& sender,
      shared::protocol::FrameMsgType msg_type,
      std::vector<uint8_t> payload);

  // Drains one queued frame for an online endpoint (used when delivery callback is deferred).
  std::optional<RamOnlyQueuedFrame> pop_queued_frame(const DeviceEndpointKey& endpoint);

  // Graceful shutdown: broadcasts TrackBShutdownWipe to all online Track B peers
  // and wipes all in-memory session bindings and queues.
  void broadcast_shutdown_wipe(int64_t server_time_ms, std::string_view reason) noexcept;

  size_t active_session_count() const;

 private:
  struct OnlineEndpointState {
    FrameDeliveryCallback delivery_cb;
    std::deque<RamOnlyQueuedFrame> queue;
    size_t queued_bytes = 0;
  };

  struct BoundSession {
    DeviceEndpointKey endpoint_a;
    DeviceEndpointKey endpoint_b;
  };

  static void wipe_queue(std::deque<RamOnlyQueuedFrame>& q) noexcept;

  Limits limits_;
  mutable std::mutex mutex_;
  std::unordered_map<DeviceEndpointKey, OnlineEndpointState, DeviceEndpointKeyHash> online_devices_;
  std::unordered_map<std::string, BoundSession> sessions_;
};

}  // namespace teleneko::server::track_b

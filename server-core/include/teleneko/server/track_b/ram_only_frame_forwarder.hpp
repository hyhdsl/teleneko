/**
 * @file ram_only_frame_forwarder.hpp
 * @brief RAM-only 1:1 device-bound online forwarder for Track B (`s_<uuidv7>`) secret sessions.
 *
 * Architectural role:
 *   Compiled into the isolated `teleneko_server_track_b` static library, which links
 *   ONLY `teleneko_shared`, `spdlog`, and `pthread` (zero SQLite, MySQL, or CAS
 *   dependencies at compile and link time). Serves as the sole runtime component
 *   forwarding Track B Double-Ratchet frames between pairs of online registered-user
 *   devices strictly in volatile RAM.
 *
 * Thread-safety:
 *   Internally synchronized by `mutable std::mutex mutex_`. All `FrameDeliveryCallback`
 *   invocations occur strictly outside `mutex_` to prevent lock-order inversions with
 *   Asio per-connection strands.
 */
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

/**
 * @brief Composite key uniquely identifying a single registered-user device endpoint.
 *
 * @security Guests (`g_<uuidv7>`) are strictly forbidden on Track B; only registered
 *           `u_<uuidv7>` + `d_<uuidv7>` pairs are accepted.
 */
struct DeviceEndpointKey {
  std::string user_id;    ///< Registered user identifier (`u_<uuidv7>`).
  std::string device_id;  ///< Enrolled device identifier (`d_<uuidv7>`).

  bool operator==(const DeviceEndpointKey& o) const noexcept = default;
};

/**
 * @brief Hash functor enabling `DeviceEndpointKey` as an `std::unordered_map` key.
 */
struct DeviceEndpointKeyHash {
  size_t operator()(const DeviceEndpointKey& k) const noexcept {
    return std::hash<std::string>{}(k.user_id) ^ (std::hash<std::string>{}(k.device_id) << 1U);
  }
};

/**
 * @brief In-memory queued Track B frame awaiting delivery to an online peer device.
 */
struct RamOnlyQueuedFrame {
  shared::protocol::FrameMsgType msg_type;  ///< Track B protocol frame type.
  std::vector<uint8_t> payload;             ///< End-to-end encrypted payload (zeroized on wipe).
};

/**
 * @brief Track B (`s_<uuidv7>`) RAM-only 1:1 device-bound online forwarder.
 *
 * Security & Thread-Safety Invariants:
 * - Zero database tables, zero disk I/O, and zero content logs.
 * - Thread-safe via `mutex_`; delivery callbacks are invoked outside the lock to
 *   prevent lock inversion with Asio connection strands.
 * - Bounded in-memory queue per online endpoint; rejects offline peers (`TrackBPeerOffline`)
 *   and full queues (`TrackBBackpressureFull`) immediately—no offline store-and-forward.
 * - Destructor and `broadcast_shutdown_wipe()` zeroize all queued payload buffers via
 *   `sodium_memzero` before releasing memory.
 */
class RamOnlyFrameForwarder {
 public:
  /**
   * @brief Per-endpoint and global RAM backpressure limits.
   */
  struct Limits {
    size_t max_queued_frames_per_endpoint = 64;                ///< Maximum queued frames per online device.
    size_t max_queued_bytes_per_endpoint = 4U * 1024U * 1024U; ///< Maximum queued bytes (4 MiB) per online device.
    size_t max_sessions_per_endpoint = 64;                     ///< Maximum concurrent Track B sessions bound to one online device.
    size_t max_total_sessions = 16384;                         ///< Global cap on concurrent in-memory Track B sessions.
  };

  /// @brief Push callback invoked to deliver a forwarded Track B frame to an online device.
  using FrameDeliveryCallback =
      std::function<void(shared::protocol::FrameMsgType, const std::vector<uint8_t>&)>;

  /**
   * @brief Constructs the forwarder with explicit per-endpoint backpressure limits.
   * @param limits  Frame count and byte caps per online device.
   */
  explicit RamOnlyFrameForwarder(Limits limits);

  /// @brief Constructs the forwarder with default `Limits`.
  RamOnlyFrameForwarder() : RamOnlyFrameForwarder(Limits{}) {}

  /**
   * @brief Zeroizes all remaining queued payloads and clears all session bindings.
   */
  ~RamOnlyFrameForwarder();

  /**
   * @brief Registers an authenticated registered-user device as online for Track B push delivery.
   *
   * Rejects guest IDs (`g_*`) or malformed user/device IDs.
   *
   * @param endpoint     Registered user + device endpoint key.
   * @param delivery_cb  Callback used to push frames (may be empty if caller polls via `pop_queued_frame()`).
   * @return `ProtocolErrorCode::Ok` on success, or an authorization/validation error code.
   */
  shared::protocol::ProtocolErrorCode register_online_device(
      const DeviceEndpointKey& endpoint,
      FrameDeliveryCallback delivery_cb);

  /**
   * @brief Unregisters a disconnected device and immediately wipes all queued frames and bound sessions.
   *
   * @param endpoint  Disconnected device endpoint key.
   */
  void unregister_online_device(const DeviceEndpointKey& endpoint) noexcept;

  /**
   * @brief Binds a strict 1:1 Track B session (`s_<uuidv7>`) to two online registered-user devices.
   *
   * @param session_id  Track B session identifier (must have prefix `s_`).
   * @param endpoint_a  First participating device endpoint (must be online).
   * @param endpoint_b  Second participating device endpoint (must be online and distinct).
   * @return `ProtocolErrorCode::Ok` on success, or `TrackBPeerOffline` / `CrossTrackViolation` / `Conflict`.
   */
  shared::protocol::ProtocolErrorCode bind_session(
      std::string_view session_id,
      const DeviceEndpointKey& endpoint_a,
      const DeviceEndpointKey& endpoint_b);

  /**
   * @brief Forwards an encrypted Track B frame to the bound peer device.
   *
   * Never stores offline messages. Delivers immediately via the peer's callback when
   * registered, or enqueues up to `Limits` for polling consumers.
   *
   * @param session_id  Track B session identifier (`s_<uuidv7>`).
   * @param sender      Authenticated sending device endpoint (must be bound to @p session_id).
   * @param msg_type    Track B protocol message type.
   * @param payload     Encrypted frame payload bytes.
   * @return `ProtocolErrorCode::Ok`, `TrackBPeerOffline`, `Forbidden`, or `TrackBBackpressureFull`.
   */
  shared::protocol::ProtocolErrorCode forward_frame(
      std::string_view session_id,
      const DeviceEndpointKey& sender,
      shared::protocol::FrameMsgType msg_type,
      std::vector<uint8_t> payload);

  /**
   * @brief Drains one queued frame for an online endpoint (used when delivery callback is deferred).
   *
   * @param endpoint  Online device endpoint key.
   * @return Next queued `RamOnlyQueuedFrame`, or `std::nullopt` if empty or offline.
   */
  std::optional<RamOnlyQueuedFrame> pop_queued_frame(const DeviceEndpointKey& endpoint);

  /**
   * @brief Graceful shutdown: broadcasts `TrackBShutdownWipe` to all online peers and wipes RAM state.
   *
   * Zeroizes all queued frame payloads via `sodium_memzero`, clears all session bindings,
   * and notifies connected devices so clients can immediately zeroize local ratchet state.
   *
   * @param server_time_ms  Server shutdown timestamp (UTC epoch ms).
   * @param reason          Human-readable shutdown reason sent in the wipe frame.
   */
  void broadcast_shutdown_wipe(int64_t server_time_ms, std::string_view reason) noexcept;

  /// @brief Returns the number of currently bound in-memory Track B sessions.
  size_t active_session_count() const;

 private:
  /// @brief Per-device online delivery callback, bounded fallback queue, and active session count.
  struct OnlineEndpointState {
    FrameDeliveryCallback delivery_cb;      ///< Strand-safe async push callback (optional).
    std::deque<RamOnlyQueuedFrame> queue;   ///< Bounded RAM queue used when `delivery_cb` is empty.
    size_t queued_bytes = 0;                ///< Total payload bytes currently buffered in `queue`.
    size_t active_sessions = 0;             ///< Number of active Track B sessions currently bound to this endpoint.
  };

  /// @brief Strict 1:1 device binding for a single Track B session.
  struct BoundSession {
    DeviceEndpointKey endpoint_a;  ///< Initiating device endpoint.
    DeviceEndpointKey endpoint_b;  ///< Peer device endpoint.
  };

  /// @brief Securely zeroizes every payload buffer in @p q via `sodium_memzero` and clears @p q.
  static void wipe_queue(std::deque<RamOnlyQueuedFrame>& q) noexcept;

  Limits limits_;  ///< Configured per-endpoint backpressure caps.
  mutable std::mutex mutex_;  ///< Protects `online_devices_` and `sessions_`.
  std::unordered_map<DeviceEndpointKey, OnlineEndpointState, DeviceEndpointKeyHash> online_devices_; ///< Active online devices.
  std::unordered_map<std::string, BoundSession> sessions_; ///< Active 1:1 Track B session bindings.
};

}  // namespace teleneko::server::track_b

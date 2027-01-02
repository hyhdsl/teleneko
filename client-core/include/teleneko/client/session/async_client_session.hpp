/**
 * @file async_client_session.hpp
 * @brief Full-duplex asynchronous TLS 1.3 client engine with unified ClientCommand/ClientEvent I/O.
 *
 * Drives a dedicated background Asio `io_context` thread, manages TLS 1.3 connection
 * lifecycle (direct or via SOCKS5/HTTP CONNECT proxy), periodic heartbeats with
 * liveness watchdog, optional exponential-backoff reconnection, bounded outbound
 * write queuing, and `uint16_t request_id` correlation separating client request
 * responses from interleaved server push frames.
 *
 * Thread safety & locking discipline:
 * - Public methods (`start`, `stop`, `submit`, `set_event_callback`, `poll_events`,
 *   `wait_for_event`, `is_connected`) are safe to call from any frontend thread.
 * - All socket, resolver, timer, and `write_queue_` operations execute strictly on
 *   `io_thread_` via `asio::post(io_ctx_, ...)`, requiring no socket mutex.
 * - `event_mutex_` guards `event_queue_` and `event_cb_`; `emit_event()` copies
 *   `event_cb_` under the lock and invokes it *outside* the lock so callbacks may
 *   safely call `submit()` without deadlocking.
 */

#pragma once

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include "teleneko/client/session/client_io_contract.hpp"

namespace teleneko::client::session {

/**
 * @brief Thread-safe asynchronous TLS 1.3 client engine for TUI, GUI, and bot frontends.
 */
class AsyncClientSession {
 public:
  /// Optional push-style callback invoked whenever a `ClientEvent` is produced.
  using EventCallback = std::function<void(const ClientEvent&)>;

  /// Maximum pending outbound frames before triggering a protective disconnect.
  static constexpr size_t kMaxWriteQueueFrames = 256;
  /// Maximum aggregate queued outbound bytes (8 MiB) to bound client RAM under slow links.
  static constexpr size_t kMaxWriteQueueBytes = 8U * 1024U * 1024U;

  /**
   * @brief Constructs an `AsyncClientSession` with the given endpoint and TLS settings.
   * @param cfg Connection, TLS, heartbeat, and reconnect configuration.
   */
  explicit AsyncClientSession(ClientSessionConfig cfg);

  /**
   * @brief Stops the background I/O thread and closes any active TLS connection.
   */
  ~AsyncClientSession();

  AsyncClientSession(const AsyncClientSession&) = delete;
  AsyncClientSession& operator=(const AsyncClientSession&) = delete;

  /**
   * @brief Registers an optional callback invoked for every emitted `ClientEvent`.
   *
   * Events are also buffered in the internal queue for `poll_events()` / `wait_for_event()`
   * when no callback is set.
   */
  void set_event_callback(EventCallback cb);

  /**
   * @brief Starts the background Asio thread and initiates the TLS 1.3 connection.
   * @return `true` if started; `false` if already running.
   */
  bool start();

  /**
   * @brief Stops the session, closes the socket, and joins the background thread.
   */
  void stop();

  /**
   * @brief Returns `true` if the TLS 1.3 stream is currently connected.
   */
  bool is_connected() const noexcept { return connected_.load(std::memory_order_acquire); }

  /**
   * @brief Submits a `ClientCommand` to the background engine.
   *
   * Allocates a non-zero `uint16_t request_id` (`1..65535`) for wire commands so
   * the caller can correlate the eventual `EvtResponseFrame` or `EvtProtocolError`.
   *
   * @param cmd Frontend command to execute.
   * @return Assigned `request_id` (`0` for `CmdDisconnect` or if session is stopped).
   */
  uint16_t submit(ClientCommand cmd);

  /**
   * @brief Drains all currently queued `ClientEvent` items without blocking.
   */
  std::vector<ClientEvent> poll_events();

  /**
   * @brief Waits up to @p timeout for the next queued `ClientEvent`.
   * @param timeout Maximum wait duration.
   * @return Next `ClientEvent`, or `std::nullopt` on timeout.
   */
  std::optional<ClientEvent> wait_for_event(std::chrono::milliseconds timeout);

 private:
  uint16_t allocate_request_id() noexcept;                                 ///< Allocates next non-zero `uint16_t` request ID.
  void emit_event(ClientEvent ev);                                         ///< Delivers event to callback or queues for polling.
  void begin_connect();                                                    ///< Runs proxy/TCP connect + TLS 1.3 + SPKI verification.
  void schedule_reconnect();                                               ///< Arms exponential-backoff reconnect timer.
  void start_read_header();                                                ///< Initiates async 16-byte binary header read.
  void start_read_payload(shared::protocol::BinaryFrameHeader hdr);        ///< Reads `hdr.payload_len` bytes and dispatches event.
  void enqueue_wire_frame(std::vector<uint8_t> wire_frame);                ///< Enqueues serialized wire frame on I/O thread.
  void pump_write_queue();                                                 ///< Sequentially flushes `write_queue_` via `async_write`.
  void arm_heartbeat_timer();                                              ///< Schedules periodic `ControlHeartbeat` + watchdog timer.
  void handle_transport_error(const std::string& reason);                  ///< Tears down stream, emits disconnect, optionally reconnects.
  void close_stream_on_io_thread();                                        ///< Closes TLS socket and resets write queue on I/O thread.

  ClientSessionConfig cfg_;                                                ///< Immutable connection, TLS, heartbeat, and backoff config.
  asio::io_context io_ctx_;                                                ///< Dedicated Asio reactor driven by `io_thread_`.
  asio::ssl::context ssl_ctx_;                                             ///< TLS 1.3-only OpenSSL context.
  std::optional<asio::executor_work_guard<asio::io_context::executor_type>> work_guard_; ///< Keeps `io_ctx_.run()` alive across reconnects.
  std::shared_ptr<asio::ssl::stream<asio::ip::tcp::socket>> stream_;       ///< Active TLS stream (identity checked to ignore stale callbacks).
  asio::ip::tcp::resolver resolver_;                                       ///< Async DNS resolver for direct or proxy endpoints.
  asio::steady_timer connect_timer_;                                       ///< Bounded connect + TLS handshake deadline timer.
  asio::steady_timer heartbeat_timer_;                                     ///< Periodic heartbeat dispatch timer.
  asio::steady_timer heartbeat_timeout_timer_;                             ///< Watchdog firing if no server frame arrives after heartbeat.
  asio::steady_timer reconnect_timer_;                                     ///< Exponential-backoff delay timer between reconnect attempts.

  std::thread io_thread_;                                                  ///< Background thread running `io_ctx_.run()`.
  std::atomic<bool> running_{false};                                       ///< True between `start()` and `stop()`.
  std::atomic<bool> stop_requested_{false};                                ///< Suppresses auto-reconnect and stale error callbacks during teardown.
  std::atomic<bool> connected_{false};                                     ///< True once TLS 1.3 + SPKI verification succeeds until drop.
  std::atomic<uint16_t> next_request_id_{1};                               ///< Monotonic non-zero request correlation counter.

  uint32_t reconnect_attempt_ = 0;                                         ///< Consecutive failed reconnect counter (reset on connect).
  uint64_t heartbeat_seq_ = 0;                                             ///< Monotonic heartbeat sequence number.

  std::array<uint8_t, shared::protocol::BinaryFrameHeader::kEncodedSize> read_hdr_buf_{}; ///< Reusable 16-byte header receive buffer.
  std::vector<uint8_t> read_payload_buf_;                                  ///< Reusable frame payload receive buffer.

  std::deque<std::vector<uint8_t>> write_queue_;                           ///< FIFO outbound wire frames (I/O thread only).
  size_t queued_write_bytes_ = 0;                                          ///< Current sum of bytes in `write_queue_`.
  bool writing_ = false;                                                   ///< True while an `asio::async_write` is in flight.

  std::mutex event_mutex_;                                                 ///< Synchronizes `event_queue_`, `event_cv_`, and `event_cb_`.
  std::condition_variable event_cv_;                                       ///< Signals `wait_for_event()` callers on new queued events.
  std::deque<ClientEvent> event_queue_;                                    ///< Buffered events when no push callback is installed.
  EventCallback event_cb_;                                                 ///< Optional push callback invoked outside `event_mutex_`.
};

}  // namespace teleneko::client::session

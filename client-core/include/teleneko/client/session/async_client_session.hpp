/**
 * @file async_client_session.hpp
 * @brief Full-duplex asynchronous TLS 1.3 client engine with unified ClientCommand/ClientEvent I/O.
 *
 * Drives a dedicated background Asio `io_context` thread, manages TLS 1.3 connection
 * lifecycle, periodic heartbeats, optional exponential-backoff reconnection, bounded
 * outbound write queuing, and `uint16_t request_id` correlation separating client
 * request responses from interleaved server push frames.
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

  static constexpr size_t kMaxWriteQueueFrames = 256;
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
  uint16_t allocate_request_id() noexcept;
  void emit_event(ClientEvent ev);
  void begin_connect();
  void schedule_reconnect();
  void start_read_header();
  void start_read_payload(shared::protocol::BinaryFrameHeader hdr);
  void enqueue_wire_frame(std::vector<uint8_t> wire_frame);
  void pump_write_queue();
  void arm_heartbeat_timer();
  void handle_transport_error(const std::string& reason);
  void close_stream_on_io_thread();

  ClientSessionConfig cfg_;
  asio::io_context io_ctx_;
  asio::ssl::context ssl_ctx_;
  std::optional<asio::executor_work_guard<asio::io_context::executor_type>> work_guard_;
  std::shared_ptr<asio::ssl::stream<asio::ip::tcp::socket>> stream_;
  asio::ip::tcp::resolver resolver_;
  asio::steady_timer connect_timer_;
  asio::steady_timer heartbeat_timer_;
  asio::steady_timer heartbeat_timeout_timer_;
  asio::steady_timer reconnect_timer_;

  std::thread io_thread_;
  std::atomic<bool> running_{false};
  std::atomic<bool> stop_requested_{false};
  std::atomic<bool> connected_{false};
  std::atomic<uint16_t> next_request_id_{1};

  uint32_t reconnect_attempt_ = 0;
  uint64_t heartbeat_seq_ = 0;

  std::array<uint8_t, shared::protocol::BinaryFrameHeader::kEncodedSize> read_hdr_buf_{};
  std::vector<uint8_t> read_payload_buf_;

  std::deque<std::vector<uint8_t>> write_queue_;
  size_t queued_write_bytes_ = 0;
  bool writing_ = false;

  std::mutex event_mutex_;
  std::condition_variable event_cv_;
  std::deque<ClientEvent> event_queue_;
  EventCallback event_cb_;
};

}  // namespace teleneko::client::session

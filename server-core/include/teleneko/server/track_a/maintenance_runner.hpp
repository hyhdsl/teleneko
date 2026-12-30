/**
 * @file maintenance_runner.hpp
 * @brief Periodic Track A retention pruning, CAS blob GC, and automated Merkle checkpointing.
 *
 * Pure synchronous runner designed to be invoked periodically from an Asio timer
 * in `teleneko-server` or deterministically from unit tests. Strictly scoped to
 * Track A (`c_<uuidv7>`) with zero Track B visibility.
 */
#pragma once

#include <cstdint>

#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"

namespace teleneko::server::track_a {

/**
 * @brief Summary metrics produced by a single `TrackAMaintenanceRunner::run_once()` cycle.
 */
struct MaintenanceRunReport {
  uint64_t chats_scanned = 0;          ///< Number of active Track A chats inspected.
  uint64_t archived_chats_skipped = 0; ///< Number of soft-archived Track A chats explicitly skipped.
  uint64_t pruned_messages = 0;        ///< Expired Track A messages deleted across active chats.
  uint64_t pruned_media_blobs = 0;     ///< Unreferenced CAS media blobs physically unlinked.
  uint64_t checkpoints_created = 0;    ///< New signed Merkle checkpoints sealed for active chats.
  uint64_t pruned_guest_leases = 0;    ///< Expired or revoked Track A guest leases purged.
};

/**
 * @brief Executes scheduled Track A retention cleanup and automated Merkle checkpointing.
 */
class TrackAMaintenanceRunner {
 public:
  TrackAMaintenanceRunner(storage::ITrackAStore& store,
                          TrackAChatService& track_a,
                          CasMediaStorage& cas_media);

  /// @brief Configures keyset pagination batch size for scanning Track A chats (default 500).
  void set_chat_page_size(uint32_t page_size) noexcept {
    chat_page_size_ = page_size == 0U ? 1U : page_size;
  }

  /**
   * @brief Runs one complete retention-prune, CAS GC, and Merkle-checkpoint pass at @p now_ms.
   *
   * @param now_ms Current wall-clock timestamp in UTC epoch milliseconds.
   * @return `MaintenanceRunReport` summarizing items processed.
   */
  MaintenanceRunReport run_once(int64_t now_ms);

 private:
  storage::ITrackAStore& store_;
  TrackAChatService& track_a_;
  CasMediaStorage& cas_media_;
  uint32_t chat_page_size_ = 500;
};

}  // namespace teleneko::server::track_a

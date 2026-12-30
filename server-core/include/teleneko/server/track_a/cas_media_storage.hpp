/**
 * @file cas_media_storage.hpp
 * @brief Content-Addressable Storage (CAS) for Track A encrypted media attachments.
 *
 * Stores encrypted media blobs sharded by SHA-256 hex prefix under `<media_root>/blobs/`,
 * enforces chat-scoped retention authorization on downloads, and performs reference-counted
 * garbage collection coordinated with `ITrackAStore`.
 */
#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/server/storage/repository_interfaces.hpp"

namespace teleneko::server::track_a {

/**
 * @brief Content-Addressable Storage (CAS) for Track A encrypted media attachments.
 *
 * Physical layout: `<media_root>/blobs/<sha256[0..1]>/<sha256[2..3]>/<sha256>`
 *
 * Security & Storage Invariants:
 * - Filesystem paths NEVER contain `chat_id` (`c_<uuidv7>`) or user metadata,
 *   preventing metadata leakage through directory structures and enabling deduplication.
 * - Writes are crash-safe (atomic write-to-temp + rename).
 * - Downloads require an active `chat_media_refs` binding in the requested chat
 *   whose timestamp is not older than `effective_cutoff_ms` (otherwise HTTP 410 Gone).
 * - Physical GC only unlinks blobs with zero `ACTIVE` and zero `RECALLED_RETAINED`
 *   references in the database, preserving recalled attachments needed for offline audit.
 */
class CasMediaStorage {
 public:
  /**
   * @brief Constructs the CAS storage manager rooted at @p media_root.
   *
   * @param media_root  Root directory under which `blobs/` shards are stored.
   * @param store       Track A repository tracking `media_blobs` and `chat_media_refs`.
   */
  CasMediaStorage(std::filesystem::path media_root, storage::ITrackAStore& store);

  /**
   * @brief Computes SHA-256, atomically writes an encrypted blob to disk, and registers it in DB.
   *
   * Deduplicates automatically if a blob with the same SHA-256 already exists on disk.
   *
   * @param encrypted_bytes  Client-encrypted media payload bytes.
   * @param mime_hint        Client-supplied MIME type hint.
   * @param now_ms           Upload timestamp in UTC Unix epoch milliseconds.
   * @return Registered `MediaBlobRecord` (including computed `sha256_hex` and relative path).
   */
  storage::StorageResult<storage::MediaBlobRecord> store_encrypted_blob(
      std::span<const uint8_t> encrypted_bytes,
      std::string_view mime_hint,
      int64_t now_ms);

  /**
   * @brief Authorizes and reads an encrypted media blob for a Track A chat.
   *
   * Verifies via `ITrackAStore::resolve_authorized_media_download()` that @p chat_id
   * holds an active, unexpired reference to @p sha256_hex with `epoch >= min_epoch`
   * before reading disk bytes.
   *
   * @param chat_id              Requesting Track A chat (`c_<uuidv7>`).
   * @param sha256_hex           64-char lowercase SHA-256 digest of the requested blob.
   * @param effective_cutoff_ms  Retention cutoff timestamp (UTC epoch ms).
   * @param min_epoch            Minimum permitted epoch (`0` = no epoch filter).
   * @return Raw encrypted blob bytes on success, or `ExpiredGone` / `Forbidden` / `NotFound`.
   */
  storage::StorageResult<std::vector<uint8_t>> load_authorized_blob(
      std::string_view chat_id,
      std::string_view sha256_hex,
      int64_t effective_cutoff_ms,
      uint64_t min_epoch = 0);

  /**
   * @brief Deletes unreferenced `media_blobs` rows and unlinks their physical files from disk.
   *
   * Also sweeps stale orphan `.tmp.*` staging files left behind by interrupted uploads.
   *
   * @param batch_limit  Maximum number of unreferenced blobs to collect in a single GC pass.
   * @return Number of physical DB-tracked blobs reclaimed on success.
   */
  storage::StorageResult<uint64_t> prune_unreferenced_blobs(uint32_t batch_limit = 256);

  /**
   * @brief Sweeps orphaned `.tmp.*` staging files under `<media_root>/blobs/` older than @p min_age.
   *
   * @param min_age  Minimum file age before a staging file is considered orphaned (default: 1 hour).
   * @return Number of orphan staging files removed from disk.
   */
  uint64_t sweep_orphan_staging_files(std::chrono::seconds min_age = std::chrono::hours(1));

 private:
  std::filesystem::path media_root_;  ///< Base filesystem directory for sharded CAS blobs.
  storage::ITrackAStore& store_;      ///< Track A repository managing blob metadata and refcounts.
};

}  // namespace teleneko::server::track_a

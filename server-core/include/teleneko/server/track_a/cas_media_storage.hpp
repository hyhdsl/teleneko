/**
 * @file cas_media_storage.hpp
 * @brief Content-Addressable Storage (CAS) for Track A encrypted media attachments.
 *
 * Architectural role:
 *   Compiled inside `teleneko_server_storage` (strictly Track A; never linked by Track B).
 *   Stores client-encrypted media blobs sharded by SHA-256 hex prefix under
 *   `<media_root>/blobs/<sha256[0..1]>/<sha256[2..3]>/<sha256>`, enforces per-user and
 *   global storage quotas, authorizes ranged downloads against `ITrackAStore` chat
 *   retention windows, and performs reference-counted garbage collection plus stale
 *   `.tmp.*` staging file cleanup.
 *
 * Thread-safety:
 *   Holds a reference to thread-safe `ITrackAStore` and immutable `media_root_` after
 *   construction. Configure quota/grace setters during startup before concurrent I/O;
 *   disk writes use unique temp files + atomic rename so concurrent uploads/reads are safe.
 */
#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <optional>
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
/**
 * @brief Byte-range slice returned by ranged CAS reads (`seekg` + strict `gcount()` check).
 */
struct MediaBlobSlice {
  std::vector<uint8_t> data;       ///< Slice payload bytes (exact length read from disk).
  uint64_t offset = 0;             ///< Clamped byte offset where `data` starts.
  uint64_t total_size_bytes = 0;   ///< Total verified blob size on disk.
  bool is_final_chunk = true;      ///< True when `offset + data.size() >= total_size_bytes`.
};

/**
 * @brief Content-Addressable Storage manager for Track A encrypted media and avatars.
 *
 * Coordinates atomic crash-safe blob writes, quota enforcement, retention-gated
 * ranged reads, and reference-counted garbage collection against `ITrackAStore`.
 */
class CasMediaStorage {
 public:
  /// @brief Default upload grace period before an unreferenced blob becomes GC-eligible (15 min).
  static constexpr int64_t kDefaultUploadGraceMs = 15LL * 60LL * 1000LL;
  /// @brief Default per-user CAS media storage quota (512 MiB; 0 = unlimited).
  static constexpr uint64_t kDefaultPerUserQuotaBytes = 512ULL * 1024ULL * 1024ULL;
  /// @brief Default tenant-wide CAS media storage quota (16 GiB; 0 = unlimited).
  static constexpr uint64_t kDefaultGlobalQuotaBytes = 16ULL * 1024ULL * 1024ULL * 1024ULL;
  /// @brief Maximum permitted single avatar blob upload size (1 MiB).
  static constexpr size_t kMaxAvatarUploadBytes = 1U * 1024U * 1024U;

  /**
   * @brief Constructs the CAS storage manager rooted at @p media_root.
   *
   * @param media_root  Root directory under which `blobs/` shards are stored.
   * @param store       Track A repository tracking `media_blobs` and `chat_media_refs`.
   */
  CasMediaStorage(std::filesystem::path media_root, storage::ITrackAStore& store);

  /// @brief Configures per-user and global CAS storage quotas in bytes (`0` disables a cap).
  void set_quota_limits(uint64_t per_user_quota_bytes, uint64_t global_quota_bytes) noexcept {
    per_user_quota_bytes_ = per_user_quota_bytes;
    global_quota_bytes_ = global_quota_bytes;
  }

  /// @brief Configures the upload-to-attach GC grace window in milliseconds (`>= 0`).
  void set_upload_grace_ms(int64_t grace_ms) noexcept {
    upload_grace_ms_ = grace_ms < 0 ? 0 : grace_ms;
  }

  /**
   * @brief Computes SHA-256, checks quotas, atomically writes an encrypted blob to disk,
   *        and registers it in DB with upload grace timer and uploader ownership.
   *
   * Deduplicates automatically if a blob with the same SHA-256 already exists on disk.
   *
   * @param encrypted_bytes   Client-encrypted media payload bytes.
   * @param mime_hint         Client-supplied MIME type hint.
   * @param now_ms            Upload timestamp in UTC Unix epoch milliseconds.
   * @param uploader_user_id  Optional registered uploader user ID (`u_<uuidv7>`).
   * @return Registered `MediaBlobRecord` (including computed `sha256_hex` and relative path).
   */
  storage::StorageResult<storage::MediaBlobRecord> store_encrypted_blob(
      std::span<const uint8_t> encrypted_bytes,
      std::string_view mime_hint,
      int64_t now_ms,
      std::string_view uploader_user_id = {});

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
   * @brief Authorizes and reads a byte range `[offset, offset + max_bytes)` directly via `seekg`.
   *
   * Eliminates full-file memory amplification on chunked downloads and validates file size
   * and exact `gcount()` bytes read.
   */
  storage::StorageResult<MediaBlobSlice> load_authorized_blob_slice(
      std::string_view chat_id,
      std::string_view sha256_hex,
      uint64_t offset,
      uint32_t max_bytes,
      int64_t effective_cutoff_ms,
      uint64_t min_epoch = 0);

  /**
   * @brief Authorizes and reads a byte range of an avatar blob referenced by `users.avatar_sha256`.
   */
  storage::StorageResult<MediaBlobSlice> load_authorized_avatar_slice(
      std::string_view sha256_hex,
      uint64_t offset,
      uint32_t max_bytes);

  /**
   * @brief Deletes unreferenced `media_blobs` rows whose grace period elapsed and unlinks their disk files.
   *
   * Also sweeps stale orphan `.tmp.*` staging files left behind by interrupted uploads.
   *
   * @param batch_limit  Maximum number of unreferenced blobs to collect in a single GC pass.
   * @param now_ms       Optional evaluation timestamp in UTC ms (defaults to current wall-clock UTC ms).
   * @return Number of physical DB-tracked blobs reclaimed on success.
   */
  storage::StorageResult<uint64_t> prune_unreferenced_blobs(
      uint32_t batch_limit = 256,
      std::optional<int64_t> now_ms = std::nullopt);

  /**
   * @brief Sweeps orphaned `.tmp.*` staging files under `<media_root>/blobs/` older than @p min_age.
   *
   * @param min_age  Minimum file age before a staging file is considered orphaned (default: 1 hour).
   * @return Number of orphan staging files removed from disk.
   */
  uint64_t sweep_orphan_staging_files(std::chrono::seconds min_age = std::chrono::hours(1));

 private:
  /// Validates `sha256_hex`, verifies on-disk size matches `expected_size_bytes`, and
  /// reads `[offset, offset + max_bytes)` directly via `std::ifstream::seekg`.
  storage::StorageResult<MediaBlobSlice> read_blob_slice_from_disk(
      std::string_view sha256_hex,
      uint64_t expected_size_bytes,
      uint64_t offset,
      uint32_t max_bytes);

  std::filesystem::path media_root_;  ///< Base filesystem directory for sharded CAS blobs.
  storage::ITrackAStore& store_;      ///< Track A repository managing blob metadata and refcounts.
  uint64_t per_user_quota_bytes_ = kDefaultPerUserQuotaBytes; ///< Per-user CAS quota in bytes (`0` = unlimited).
  uint64_t global_quota_bytes_ = kDefaultGlobalQuotaBytes;    ///< Global tenant CAS quota in bytes (`0` = unlimited).
  int64_t upload_grace_ms_ = kDefaultUploadGraceMs;           ///< Upload-to-message GC grace window in ms.
};

}  // namespace teleneko::server::track_a

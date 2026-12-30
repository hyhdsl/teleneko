/**
 * @file cas_media_storage.cpp
 * @brief Implementation of Track A Content-Addressable Storage (CAS) for encrypted media blobs.
 *
 * Uses crash-safe temp-file + atomic rename writes into SHA-256 sharded paths
 * (`<media_root>/blobs/<sha[0..1]>/<sha[2..3]>/<sha>`), enforces chat-scoped
 * retention authorization on reads, and unlinks disk blobs only after `ITrackAStore`
 * confirms zero `ACTIVE` and zero `RECALLED_RETAINED` references remain.
 */
#include "teleneko/server/track_a/cas_media_storage.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <fstream>

#if !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif

#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/media/media_sha256_path.hpp"

namespace teleneko::server::track_a {

namespace {

#if !defined(_WIN32)
bool write_staging_file_durable_posix(const std::filesystem::path& staging,
                                      std::span<const uint8_t> bytes,
                                      std::string& err_out) {
  const int fd = ::open(staging.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) {
    err_out = "failed to open CAS staging file";
    return false;
  }
  size_t offset = 0;
  while (offset < bytes.size()) {
    const ssize_t written = ::write(fd, bytes.data() + offset, bytes.size() - offset);
    if (written < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      err_out = "failed to write CAS blob";
      return false;
    }
    offset += static_cast<size_t>(written);
  }
  if (::fsync(fd) != 0) {
    ::close(fd);
    err_out = "failed to fsync CAS staging file";
    return false;
  }
  if (::close(fd) != 0) {
    err_out = "failed to close CAS staging file";
    return false;
  }
  return true;
}

void fsync_directory_best_effort_posix(const std::filesystem::path& dir) noexcept {
  const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY);
  if (dfd >= 0) {
    (void)::fsync(dfd);
    ::close(dfd);
  }
}
#endif

}  // namespace

using shared::protocol::ProtocolErrorCode;

CasMediaStorage::CasMediaStorage(std::filesystem::path media_root, storage::ITrackAStore& store)
    : media_root_(std::move(media_root)), store_(store) {}

storage::StorageResult<storage::MediaBlobRecord> CasMediaStorage::store_encrypted_blob(
    std::span<const uint8_t> encrypted_bytes,
    std::string_view mime_hint,
    int64_t now_ms,
    std::string_view uploader_user_id) {
  // 1. Derive content-addressed sharded path from SHA-256 digest (never contains chat_id).
  const std::string sha_hex = shared::crypto::sha256_hex(encrypted_bytes);
  const auto rel_path = shared::media::derive_cas_relative_path(sha_hex);
  const auto abs_path = shared::media::resolve_cas_absolute_path(media_root_, sha_hex);
  if (!rel_path.has_value() || !abs_path.has_value()) {
    return storage::StorageResult<storage::MediaBlobRecord>::failure(
        ProtocolErrorCode::InternalError, "failed to derive CAS path");
  }

  // 2. Enforce per-user and global CAS storage quotas when storing a new (non-dedup) blob (ST-1).
  const bool already_registered = store_.find_media_blob(sha_hex).ok();
  const uint64_t blob_size = static_cast<uint64_t>(encrypted_bytes.size());
  if (!already_registered) {
    if (per_user_quota_bytes_ > 0 && !uploader_user_id.empty()) {
      const auto used = store_.get_media_storage_usage_bytes(uploader_user_id);
      if (!used.ok()) {
        return storage::StorageResult<storage::MediaBlobRecord>::failure(used.status.code,
                                                                         used.status.message);
      }
      if (*used.value > per_user_quota_bytes_ ||
          blob_size > (per_user_quota_bytes_ - *used.value)) {
        return storage::StorageResult<storage::MediaBlobRecord>::failure(
            ProtocolErrorCode::PayloadTooLarge, "per-user CAS media storage quota exceeded");
      }
    }
    if (global_quota_bytes_ > 0) {
      const auto total_used = store_.get_total_media_storage_usage_bytes();
      if (!total_used.ok()) {
        return storage::StorageResult<storage::MediaBlobRecord>::failure(
            total_used.status.code, total_used.status.message);
      }
      if (*total_used.value > global_quota_bytes_ ||
          blob_size > (global_quota_bytes_ - *total_used.value)) {
        return storage::StorageResult<storage::MediaBlobRecord>::failure(
            ProtocolErrorCode::PayloadTooLarge, "global CAS media storage quota exceeded");
      }
    }
  }

  std::error_code ec;
  std::filesystem::create_directories(abs_path->parent_path(), ec);
  if (ec) {
    return storage::StorageResult<storage::MediaBlobRecord>::failure(
        ProtocolErrorCode::InternalError, "failed to create CAS shard directory: " + ec.message());
  }

  // 3. Deduplicate: skip disk write if the identical SHA-256 blob already exists.
  //    Otherwise write to a unique per-call staging .tmp file and atomically rename into place
  //    so concurrent uploads of the same SHA-256 blob never collide on the staging path.
  if (!std::filesystem::exists(*abs_path, ec)) {
    static std::atomic<uint64_t> g_staging_seq{0};
    auto staging = *abs_path;
#if !defined(_WIN32)
    staging += ".tmp." + std::to_string(static_cast<unsigned long long>(::getpid())) + "." +
               std::to_string(g_staging_seq.fetch_add(1, std::memory_order_relaxed));
    std::string write_err;
    if (!write_staging_file_durable_posix(staging, encrypted_bytes, write_err)) {
      std::filesystem::remove(staging, ec);
      return storage::StorageResult<storage::MediaBlobRecord>::failure(
          ProtocolErrorCode::InternalError, write_err);
    }
#else
    staging += ".tmp." + std::to_string(g_staging_seq.fetch_add(1, std::memory_order_relaxed));
    std::ofstream ofs(staging, std::ios::binary | std::ios::trunc);
    if (!ofs) {
      return storage::StorageResult<storage::MediaBlobRecord>::failure(
          ProtocolErrorCode::InternalError, "failed to open CAS staging file");
    }
    if (!encrypted_bytes.empty()) {
      ofs.write(reinterpret_cast<const char*>(encrypted_bytes.data()),
                static_cast<std::streamsize>(encrypted_bytes.size()));
    }
    ofs.flush();
    ofs.close();
    if (!ofs) {
      std::filesystem::remove(staging, ec);
      return storage::StorageResult<storage::MediaBlobRecord>::failure(
          ProtocolErrorCode::InternalError, "failed to write CAS blob");
    }
#endif
    std::filesystem::rename(staging, *abs_path, ec);
    if (ec) {
      std::error_code rm_ec;
      std::filesystem::remove(staging, rm_ec);
      // If another concurrent uploader committed the identical content-addressed blob first,
      // treat deduplication as success.
      std::error_code ex_ec;
      if (!std::filesystem::exists(*abs_path, ex_ec)) {
        return storage::StorageResult<storage::MediaBlobRecord>::failure(
            ProtocolErrorCode::InternalError, "failed to commit CAS blob: " + ec.message());
      }
    } else {
#if !defined(_WIN32)
      fsync_directory_best_effort_posix(abs_path->parent_path());
#endif
    }
  }

  // 4. Idempotently register blob metadata in media_blobs table with upload grace window (ST-2)
  //    and uploader ownership (ST-7).
  storage::MediaBlobRecord rec;
  rec.sha256_hex = sha_hex;
  rec.size_bytes = blob_size;
  rec.storage_rel_path = *rel_path;
  rec.mime_hint = std::string(mime_hint);
  rec.created_at_ms = now_ms;
  rec.uploader_user_id = std::string(uploader_user_id);
  rec.gc_eligible_after_ms = now_ms + upload_grace_ms_;

  const auto st = store_.register_media_blob(rec);
  if (!st.ok()) {
    return storage::StorageResult<storage::MediaBlobRecord>::failure(st.code, st.message);
  }
  return storage::StorageResult<storage::MediaBlobRecord>::success(std::move(rec));
}

storage::StorageResult<MediaBlobSlice> CasMediaStorage::read_blob_slice_from_disk(
    std::string_view sha256_hex,
    uint64_t expected_size_bytes,
    uint64_t offset,
    uint32_t max_bytes) {
  const auto abs_path = shared::media::resolve_cas_absolute_path(media_root_, sha256_hex);
  if (!abs_path.has_value()) {
    return storage::StorageResult<MediaBlobSlice>::failure(
        ProtocolErrorCode::InvalidIdentifier, "invalid CAS path");
  }

  std::ifstream ifs(*abs_path, std::ios::binary | std::ios::ate);
  if (!ifs) {
    return storage::StorageResult<MediaBlobSlice>::failure(
        ProtocolErrorCode::NotFound, "CAS blob missing on disk");
  }
  const std::streampos raw_size = ifs.tellg();
  if (raw_size < 0 || !ifs.good()) {
    return storage::StorageResult<MediaBlobSlice>::failure(
        ProtocolErrorCode::InternalError, "failed to stat CAS blob size on disk");
  }
  const uint64_t total_size = static_cast<uint64_t>(raw_size);
  if (total_size != expected_size_bytes) {
    return storage::StorageResult<MediaBlobSlice>::failure(
        ProtocolErrorCode::InternalError, "CAS blob size on disk does not match DB metadata");
  }

  const uint64_t clamped_offset = std::min<uint64_t>(offset, total_size);
  const uint64_t remaining = total_size - clamped_offset;
  const uint64_t to_read_u64 =
      (max_bytes == 0U) ? remaining : std::min<uint64_t>(max_bytes, remaining);
  const size_t to_read = static_cast<size_t>(to_read_u64);

  MediaBlobSlice slice;
  slice.offset = clamped_offset;
  slice.total_size_bytes = total_size;
  if (to_read > 0U) {
    ifs.seekg(static_cast<std::streamoff>(clamped_offset), std::ios::beg);
    if (!ifs.good()) {
      return storage::StorageResult<MediaBlobSlice>::failure(
          ProtocolErrorCode::InternalError, "failed to seek CAS blob offset");
    }
    slice.data.resize(to_read);
    ifs.read(reinterpret_cast<char*>(slice.data.data()), static_cast<std::streamsize>(to_read));
    const std::streamsize got = ifs.gcount();
    if (got != static_cast<std::streamsize>(to_read) || ifs.bad()) {
      return storage::StorageResult<MediaBlobSlice>::failure(
          ProtocolErrorCode::InternalError, "short read or I/O error reading CAS blob slice");
    }
  }
  slice.is_final_chunk = (clamped_offset + static_cast<uint64_t>(slice.data.size())) >= total_size;
  return storage::StorageResult<MediaBlobSlice>::success(std::move(slice));
}

storage::StorageResult<MediaBlobSlice> CasMediaStorage::load_authorized_blob_slice(
    std::string_view chat_id,
    std::string_view sha256_hex,
    uint64_t offset,
    uint32_t max_bytes,
    int64_t effective_cutoff_ms,
    uint64_t min_epoch) {
  if (!shared::media::is_valid_sha256_hex(sha256_hex)) {
    return storage::StorageResult<MediaBlobSlice>::failure(
        ProtocolErrorCode::InvalidIdentifier, "invalid sha256_hex");
  }
  const auto auth = store_.resolve_authorized_media_download(
      chat_id, sha256_hex, effective_cutoff_ms, min_epoch);
  if (!auth.ok()) {
    return storage::StorageResult<MediaBlobSlice>::failure(auth.status.code, auth.status.message);
  }
  return read_blob_slice_from_disk(sha256_hex, auth.value->size_bytes, offset, max_bytes);
}

storage::StorageResult<MediaBlobSlice> CasMediaStorage::load_authorized_avatar_slice(
    std::string_view sha256_hex,
    uint64_t offset,
    uint32_t max_bytes) {
  if (!shared::media::is_valid_sha256_hex(sha256_hex)) {
    return storage::StorageResult<MediaBlobSlice>::failure(
        ProtocolErrorCode::InvalidIdentifier, "invalid sha256_hex");
  }
  const auto auth = store_.find_avatar_media_blob(sha256_hex);
  if (!auth.ok()) {
    return storage::StorageResult<MediaBlobSlice>::failure(auth.status.code, auth.status.message);
  }
  return read_blob_slice_from_disk(sha256_hex, auth.value->size_bytes, offset, max_bytes);
}

storage::StorageResult<std::vector<uint8_t>> CasMediaStorage::load_authorized_blob(
    std::string_view chat_id,
    std::string_view sha256_hex,
    int64_t effective_cutoff_ms,
    uint64_t min_epoch) {
  auto slice = load_authorized_blob_slice(
      chat_id, sha256_hex, /*offset=*/0, /*max_bytes=*/0, effective_cutoff_ms, min_epoch);
  if (!slice.ok()) {
    return storage::StorageResult<std::vector<uint8_t>>::failure(
        slice.status.code, slice.status.message);
  }
  return storage::StorageResult<std::vector<uint8_t>>::success(std::move(slice.value->data));
}

storage::StorageResult<uint64_t> CasMediaStorage::prune_unreferenced_blobs(
    uint32_t batch_limit,
    std::optional<int64_t> now_ms) {
  const int64_t eval_now_ms =
      now_ms.value_or(std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count());
  // Atomically delete DB rows whose grace window elapsed and that have zero ACTIVE/RECALLED_RETAINED
  // refs and zero users.avatar_sha256 refs first, then unlink their physical files.
  const auto reclaimed = store_.collect_and_delete_unreferenced_blobs(batch_limit, eval_now_ms);
  if (!reclaimed.ok()) {
    return storage::StorageResult<uint64_t>::failure(reclaimed.status.code, reclaimed.status.message);
  }
  uint64_t removed_files = 0;
  std::error_code ec;
  for (const auto& blob : *reclaimed.value) {
    const auto abs_path = shared::media::resolve_cas_absolute_path(media_root_, blob.sha256_hex);
    if (abs_path.has_value() && std::filesystem::remove(*abs_path, ec)) {
      ++removed_files;
    }
  }
  (void)sweep_orphan_staging_files();
  return storage::StorageResult<uint64_t>::success(removed_files);
}

uint64_t CasMediaStorage::sweep_orphan_staging_files(std::chrono::seconds min_age) {
  const auto blobs_dir = media_root_ / "blobs";
  std::error_code ec;
  if (!std::filesystem::exists(blobs_dir, ec) || !std::filesystem::is_directory(blobs_dir, ec)) {
    return 0;
  }

  const auto now_ft = std::filesystem::file_time_type::clock::now();
  uint64_t removed = 0;
  std::filesystem::recursive_directory_iterator it(
      blobs_dir, std::filesystem::directory_options::skip_permission_denied, ec);
  std::filesystem::recursive_directory_iterator end;
  for (; !ec && it != end; it.increment(ec)) {
    std::error_code entry_ec;
    if (!it->is_regular_file(entry_ec) || entry_ec) continue;
    const std::string fname = it->path().filename().string();
    if (fname.find(".tmp.") == std::string::npos) continue;

    if (min_age.count() > 0) {
      const auto mtime = it->last_write_time(entry_ec);
      if (entry_ec) continue;
      if (now_ft > mtime &&
          std::chrono::duration_cast<std::chrono::seconds>(now_ft - mtime) < min_age) {
        continue;
      }
      if (mtime >= now_ft) {
        continue;
      }
    }

    std::error_code rm_ec;
    if (std::filesystem::remove(it->path(), rm_ec) && !rm_ec) {
      ++removed;
    }
  }
  return removed;
}

}  // namespace teleneko::server::track_a

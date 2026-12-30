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

#include <atomic>
#include <cerrno>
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
    int64_t now_ms) {
  // 1. Derive content-addressed sharded path from SHA-256 digest (never contains chat_id).
  const std::string sha_hex = shared::crypto::sha256_hex(encrypted_bytes);
  const auto rel_path = shared::media::derive_cas_relative_path(sha_hex);
  const auto abs_path = shared::media::resolve_cas_absolute_path(media_root_, sha_hex);
  if (!rel_path.has_value() || !abs_path.has_value()) {
    return storage::StorageResult<storage::MediaBlobRecord>::failure(
        ProtocolErrorCode::InternalError, "failed to derive CAS path");
  }

  std::error_code ec;
  std::filesystem::create_directories(abs_path->parent_path(), ec);
  if (ec) {
    return storage::StorageResult<storage::MediaBlobRecord>::failure(
        ProtocolErrorCode::InternalError, "failed to create CAS shard directory: " + ec.message());
  }

  // 2. Deduplicate: skip disk write if the identical SHA-256 blob already exists.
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

  // 3. Idempotently register blob metadata in media_blobs table.
  storage::MediaBlobRecord rec;
  rec.sha256_hex = sha_hex;
  rec.size_bytes = encrypted_bytes.size();
  rec.storage_rel_path = *rel_path;
  rec.mime_hint = std::string(mime_hint);
  rec.created_at_ms = now_ms;

  const auto st = store_.register_media_blob(rec);
  if (!st.ok()) {
    return storage::StorageResult<storage::MediaBlobRecord>::failure(st.code, st.message);
  }
  return storage::StorageResult<storage::MediaBlobRecord>::success(std::move(rec));
}

storage::StorageResult<std::vector<uint8_t>> CasMediaStorage::load_authorized_blob(
    std::string_view chat_id,
    std::string_view sha256_hex,
    int64_t effective_cutoff_ms,
    uint64_t min_epoch) {
  if (!shared::media::is_valid_sha256_hex(sha256_hex)) {
    return storage::StorageResult<std::vector<uint8_t>>::failure(
        ProtocolErrorCode::InvalidIdentifier, "invalid sha256_hex");
  }

  // Enforce active chat membership reference, joined_epoch floor, and retention cutoff (410 Gone)
  // before touching disk.
  const auto auth = store_.resolve_authorized_media_download(
      chat_id, sha256_hex, effective_cutoff_ms, min_epoch);
  if (!auth.ok()) {
    return storage::StorageResult<std::vector<uint8_t>>::failure(auth.status.code, auth.status.message);
  }

  const auto abs_path = shared::media::resolve_cas_absolute_path(media_root_, sha256_hex);
  if (!abs_path.has_value()) {
    return storage::StorageResult<std::vector<uint8_t>>::failure(
        ProtocolErrorCode::InvalidIdentifier, "invalid CAS path");
  }

  std::ifstream ifs(*abs_path, std::ios::binary | std::ios::ate);
  if (!ifs) {
    return storage::StorageResult<std::vector<uint8_t>>::failure(
        ProtocolErrorCode::NotFound, "CAS blob missing on disk");
  }
  const auto file_size = ifs.tellg();
  ifs.seekg(0, std::ios::beg);
  std::vector<uint8_t> data(static_cast<size_t>(file_size));
  if (!data.empty()) {
    ifs.read(reinterpret_cast<char*>(data.data()), file_size);
  }
  return storage::StorageResult<std::vector<uint8_t>>::success(std::move(data));
}

storage::StorageResult<uint64_t> CasMediaStorage::prune_unreferenced_blobs(uint32_t batch_limit) {
  // Atomically delete DB rows that have zero ACTIVE and zero RECALLED_RETAINED refs first,
  // then unlink the corresponding physical files so no live or audit-retained blob is ever lost.
  const auto reclaimed = store_.collect_and_delete_unreferenced_blobs(batch_limit);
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

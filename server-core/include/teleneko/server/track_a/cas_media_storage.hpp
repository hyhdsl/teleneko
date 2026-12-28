#pragma once

#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/server/storage/repository_interfaces.hpp"

namespace teleneko::server::track_a {

// Content-Addressable Storage (CAS) for Track A encrypted media attachments.
// Physical layout: <media_root>/blobs/<sha256[0..1]>/<sha256[2..3]>/<sha256>
// Invariants:
//   - Filesystem paths NEVER contain chat_id (c_<uuidv7>).
//   - Downloads require ACTIVE chat_media_refs visibility and valid retention cutoff.
//   - Physical GC only unlinks blobs with zero ACTIVE and zero RECALLED_RETAINED refs.
class CasMediaStorage {
 public:
  CasMediaStorage(std::filesystem::path media_root, storage::ITrackAStore& store);

  storage::StorageResult<storage::MediaBlobRecord> store_encrypted_blob(
      std::span<const uint8_t> encrypted_bytes,
      std::string_view mime_hint,
      int64_t now_ms);

  storage::StorageResult<std::vector<uint8_t>> load_authorized_blob(
      std::string_view chat_id,
      std::string_view sha256_hex,
      int64_t effective_cutoff_ms);

  // Deletes unreferenced media_blobs rows and unlinks their physical files from disk.
  // Returns number of physical blobs reclaimed.
  storage::StorageResult<uint64_t> prune_unreferenced_blobs(uint32_t batch_limit = 256);

 private:
  std::filesystem::path media_root_;
  storage::ITrackAStore& store_;
};

}  // namespace teleneko::server::track_a

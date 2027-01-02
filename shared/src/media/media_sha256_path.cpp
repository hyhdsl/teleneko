/**
 * @file media_sha256_path.cpp
 * @brief Implementation of SHA-256 hex validation and sharded CAS path derivation.
 *
 * Enforces strict `[0-9a-f]{64}` validation before deriving `blobs/<xx>/<yy>/<sha256>`
 * so untrusted wire digests cannot perform path traversal (`..`, `/`, `\`, NUL) or
 * leak Track A `chat_id` topology in filesystem directory names.
 */

#include "teleneko/shared/media/media_sha256_path.hpp"

namespace teleneko::shared::media {

bool is_valid_sha256_hex(std::string_view sha256_hex) noexcept {
  // Exact 64-char length check eliminates truncated or padded digests.
  if (sha256_hex.size() != 64) {
    return false;
  }
  // Allowlist lowercase ASCII hex only; rejects uppercase, path separators, dots, and control chars.
  for (char c : sha256_hex) {
    const bool is_digit = (c >= '0' && c <= '9');
    const bool is_lower_hex = (c >= 'a' && c <= 'f');
    if (!is_digit && !is_lower_hex) {
      return false;
    }
  }
  return true;
}

std::optional<std::string> derive_cas_relative_path(std::string_view sha256_hex) {
  if (!is_valid_sha256_hex(sha256_hex)) {
    return std::nullopt;
  }
  // Two-level 256x256 fan-out prevents flat directory bottlenecks on POSIX/NTFS filesystems.
  // Exact length: "blobs/" (6) + xx (2) + "/" (1) + yy (2) + "/" (1) + sha256 (64) = 76 bytes.
  std::string rel;
  rel.reserve(76);
  rel.append("blobs/");
  rel.append(sha256_hex.substr(0, 2));
  rel.push_back('/');
  rel.append(sha256_hex.substr(2, 2));
  rel.push_back('/');
  rel.append(sha256_hex);
  return rel;
}

std::optional<std::filesystem::path> resolve_cas_absolute_path(
    const std::filesystem::path& media_root,
    std::string_view sha256_hex) {
  // Safe to join directly because derive_cas_relative_path() guarantees [0-9a-f]{64} segments.
  const auto rel = derive_cas_relative_path(sha256_hex);
  if (!rel.has_value()) {
    return std::nullopt;
  }
  return media_root / std::filesystem::path(*rel);
}

}  // namespace teleneko::shared::media

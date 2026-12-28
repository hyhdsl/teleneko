#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace teleneko::shared::media {

// Validates 64-character lowercase hexadecimal SHA-256 digest.
bool is_valid_sha256_hex(std::string_view sha256_hex) noexcept;

// Derives relative CAS path "blobs/<xx>/<yy>/<sha256>" without exposing chat_id (c_<uuidv7>).
// Returns std::nullopt if sha256_hex is malformed.
std::optional<std::string> derive_cas_relative_path(std::string_view sha256_hex);

// Resolves full filesystem path under media_root safely (rejects malformed digests / traversal).
std::optional<std::filesystem::path> resolve_cas_absolute_path(
    const std::filesystem::path& media_root,
    std::string_view sha256_hex);

}  // namespace teleneko::shared::media

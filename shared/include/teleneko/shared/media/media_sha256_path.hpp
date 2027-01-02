/**
 * @file media_sha256_path.hpp
 * @brief Content-addressed storage (CAS) path derivation for encrypted media blobs.
 *
 * Maps a validated lowercase SHA-256 hex digest to a two-level sharded directory path
 * (`blobs/<xx>/<yy>/<sha256>`). By keying storage strictly on content digest rather than
 * `chat_id` (`c_<uuidv7>`), filesystem metadata does not leak chat membership or topology,
 * and strict hex validation eliminates path-traversal attacks.
 *
 * @note Track isolation: Used exclusively by Track A Content-Addressed Storage (CAS) media
 *       and avatars. Track B ephemeral media is strictly RAM-only and never touches disk.
 * @note Thread-safety: All functions are stateless, pure transformations and thread-safe.
 */

#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace teleneko::shared::media {

/**
 * @brief Validates that @p sha256_hex is a canonical 64-character lowercase hexadecimal string.
 *
 * Security invariant: Rejects uppercase characters, path separators, dots, NUL bytes, and
 * wrong lengths so validated digests are safe to embed directly in filesystem paths.
 *
 * @param sha256_hex Candidate SHA-256 hex digest.
 * @return `true` if @p sha256_hex consists of exactly 64 `[0-9a-f]` characters.
 */
bool is_valid_sha256_hex(std::string_view sha256_hex) noexcept;

/**
 * @brief Derives the sharded relative CAS path `"blobs/<xx>/<yy>/<sha256>"`.
 *
 * Uses the first two hex pairs (`<xx>`, `<yy>`) as 256-way directory fan-out buckets to
 * avoid large flat directories, without embedding `chat_id` (`c_<uuidv7>`) in the path.
 *
 * @param sha256_hex Candidate 64-character lowercase SHA-256 hex digest.
 * @return Relative POSIX-style path string on success, or `std::nullopt` if malformed.
 */
std::optional<std::string> derive_cas_relative_path(std::string_view sha256_hex);

/**
 * @brief Resolves a full filesystem path for a media blob safely beneath @p media_root.
 *
 * Because @p sha256_hex is strictly validated as `[0-9a-f]{64}` before joining, the resulting
 * path cannot escape @p media_root via directory traversal (`..` or absolute segments).
 *
 * @param media_root Base directory for media blob storage.
 * @param sha256_hex Candidate 64-character lowercase SHA-256 hex digest.
 * @return Resolved filesystem path under @p media_root, or `std::nullopt` if invalid.
 */
std::optional<std::filesystem::path> resolve_cas_absolute_path(
    const std::filesystem::path& media_root,
    std::string_view sha256_hex);

}  // namespace teleneko::shared::media

/**
 * @file local_message_search_index.hpp
 * @brief Thread-safe client-side decrypted Track A message cache, full-text search index,
 *        and per-chat unsent draft store.
 *
 * Because Track A messages are end-to-end encrypted (`DualKeyEnvelope`), the server cannot
 * perform plaintext full-text search. This component maintains decrypted Track A messages
 * in RAM for fast UI rendering and case-insensitive search while structurally rejecting
 * Track B (`s_<uuidv7>`) identifiers so secret burn-after-read messages are never indexed.
 *
 * Thread safety & zeroization boundary:
 * - Every public method acquires `mutex_` internally, making concurrent reads from UI
 *   rendering threads and writes from network/sync threads safe.
 * - Messages live strictly in RAM (never persisted to disk by this class); only Track A
 *   drafts may be exported into `EncryptedLocalVault` via `export_drafts()`.
 * - Recall (`mark_recalled()`) immediately clears decrypted content, attachments, reactions,
 *   search blobs, and dependent reply quotes.
 */

#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "teleneko/shared/protocol/message_content_codec.hpp"

namespace teleneko::client::storage {

/**
 * @brief Aggregated reaction entry for a cached Track A message.
 */
struct CachedMessageReaction {
  std::string emoji;                       ///< UTF-8 emoji sequence (e.g., `"👍"`).
  std::vector<std::string> principal_ids;  ///< Distinct reacting principal IDs (`u_*` / `g_*`).
};

/**
 * @brief Decrypted (or tombstone) Track A message entry stored in the client cache.
 */
struct CachedTrackAMessage {
  std::string chat_id;             ///< Canonical Track A chat ID (`c_<uuidv7>`).
  std::string message_id;          ///< Canonical message ID (`m_<uuidv7>`).
  uint64_t chat_seq = 0;           ///< Server-assigned per-chat sequence number.
  std::string sender_id;           ///< Author principal ID (`u_*` or `g_*`).
  std::string sender_device_id;    ///< Author device ID (`d_*`, empty for guests).
  uint64_t epoch = 1;              ///< Chat key epoch used to seal this message.
  int64_t created_at_ms = 0;       ///< Message timestamp (UTC epoch milliseconds).
  bool is_recalled = false;        ///< True if replaced by a recall tombstone.
  bool decrypted_ok = false;       ///< True if `content` was successfully decrypted.
  bool signature_verified = false; ///< True if `sig_sender` was cryptographically verified on client.
  shared::protocol::StructuredMessageContent content{};  ///< Decrypted structured payload.
  std::string reply_to_message_id; ///< Optional replied-to message ID (`m_*`).
  uint64_t reply_to_chat_seq = 0;  ///< Optional replied-to message sequence number.
  bool reply_target_recalled = false;  ///< True when quoted message was recalled/pruned.
  std::vector<std::string> mentioned_principal_ids;  ///< Explicit `@mentions`.
  bool mention_all = false;        ///< True when `@all` was triggered.
  std::vector<CachedMessageReaction> reactions;  ///< Current aggregated emoji reactions.
};

/**
 * @brief Thread-safe decrypted Track A message store, full-text search index, and draft cache.
 */
class LocalMessageSearchIndex {
 public:
  /// Maximum cached messages per Track A chat before oldest entries are evicted from RAM.
  static constexpr size_t kDefaultMaxMessagesPerChat = 2000;

  explicit LocalMessageSearchIndex(size_t max_messages_per_chat = kDefaultMaxMessagesPerChat);

  /**
   * @brief Inserts or updates a decrypted Track A message in the index.
   *
   * Structurally rejects any non-Track-A `chat_id` (such as Track B `s_<uuidv7>`).
   * @return `true` if inserted/updated; `false` if `chat_id` or `message_id` is invalid.
   */
  bool upsert_message(CachedTrackAMessage msg);

  /**
   * @brief Marks an indexed message as recalled and wipes its decrypted body/attachments.
   * @return `true` if the message was found and tombstoned.
   */
  bool mark_recalled(std::string_view chat_id, std::string_view message_id);

  /**
   * @brief Applies an incremental reaction toggle push to a cached message.
   */
  bool apply_reaction_update(std::string_view chat_id,
                             std::string_view message_id,
                             std::string_view emoji,
                             std::string_view principal_id,
                             bool added);

  /**
   * @brief Returns all cached messages for @p chat_id ordered by ascending `chat_seq`.
   */
  std::vector<CachedTrackAMessage> list_chat_messages(std::string_view chat_id) const;

  /**
   * @brief Looks up a single cached message by `(chat_id, message_id)`.
   */
  std::optional<CachedTrackAMessage> find_message(std::string_view chat_id,
                                                  std::string_view message_id) const;

  /**
   * @brief Performs case-insensitive substring search over decrypted, non-recalled Track A messages.
   *
   * Matches against message body, attachment filenames, and forward origin hints.
   * Results are returned newest-first (`created_at_ms` desc, then `chat_seq` desc).
   *
   * @param query           Non-empty search query string.
   * @param chat_id_filter  Optional Track A `c_<uuidv7>` to scope the search to one chat.
   * @param limit           Maximum results to return (clamped to `1..200`).
   * @return Matching cached messages ordered newest-first.
   */
  std::vector<CachedTrackAMessage> search(std::string_view query,
                                          std::optional<std::string_view> chat_id_filter = std::nullopt,
                                          size_t limit = 50) const;

  /**
   * @brief Saves or clears an unsent input draft for a Track A chat (`c_<uuidv7>`).
   *
   * Structurally rejects Track B `s_<uuidv7>` chat IDs. Passing empty @p text removes the draft.
   */
  bool set_draft(std::string_view chat_id, std::string text);

  /**
   * @brief Retrieves the unsent draft for @p chat_id, or empty string if none exists.
   */
  std::string get_draft(std::string_view chat_id) const;

  /**
   * @brief Exports all non-empty Track A drafts (for persisting into `EncryptedLocalVault`).
   */
  std::vector<std::pair<std::string, std::string>> export_drafts() const;

  /**
   * @brief Clears all cached messages for one chat (preserves unsent draft).
   */
  void clear_chat(std::string_view chat_id);

  /**
   * @brief Immediately purges BOTH cached messages AND unsent draft for one chat (`BD-9`).
   */
  void purge_chat(std::string_view chat_id);

  /**
   * @brief Returns the number of cached messages currently stored for @p chat_id.
   */
  size_t count_chat_messages(std::string_view chat_id) const;

  /**
   * @brief Clears all cached messages and drafts.
   */
  void clear_all();

 private:
  /** @brief Cached Track A message paired with its precomputed lowercase search index blob. */
  struct IndexedMessageEntry {
    CachedTrackAMessage msg;        ///< Full decrypted message or recall tombstone.
    std::string lower_search_blob;  ///< Pre-lowercased NUL-separated body/filename/forward blob for zero-alloc search.
  };

  /** @brief Per-chat ordered timeline plus secondary O(1) lookup and recall-cascade indices. */
  struct ChatIndexBucket {
    std::map<uint64_t, IndexedMessageEntry> by_seq;                   ///< Ordered `chat_seq -> entry`.
    std::unordered_map<std::string, uint64_t> id_to_seq;              ///< O(1) `message_id -> chat_seq`.
    std::unordered_map<std::string, std::vector<uint64_t>> reply_dependents; ///< `parent_msg_id -> replying child seqs`.
  };

  size_t max_messages_per_chat_ = kDefaultMaxMessagesPerChat; ///< Per-chat FIFO RAM eviction cap.
  mutable std::mutex mutex_;                                  ///< Guards `chats_` and `drafts_`.
  /// `chat_id ->` per-chat ordered sequence map + O(1) `message_id` & reply-dependent indices.
  std::unordered_map<std::string, ChatIndexBucket> chats_;
  /// `chat_id ->` unsent Track A draft text (strictly rejects `s_*` identifiers).
  std::unordered_map<std::string, std::string> drafts_;
};

}  // namespace teleneko::client::storage

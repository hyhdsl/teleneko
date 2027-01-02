/**
 * @file local_message_search_index.cpp
 * @brief Implementation of the thread-safe client-side Track A decrypted message cache,
 *        pre-lowercased NUL-delimited full-text search index, cascading recall tombstones,
 *        and Track A-only unsent draft store.
 */

#include "teleneko/client/storage/local_message_search_index.hpp"

#include <algorithm>
#include <cctype>

#include "teleneko/shared/identity/prefixed_uuidv7.hpp"

namespace teleneko::client::storage {

namespace {

using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;

std::string to_lower_ascii(std::string_view in) {
  std::string out;
  out.reserve(in.size());
  for (const char c : in) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return out;
}

void append_lower_ascii(std::string& dst, std::string_view in) {
  for (const char c : in) {
    dst.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
}

/**
 * @brief Concatenates lowercased searchable text fields (body, attachment filenames,
 *        and forward origin hint) separated by `'\0'` sentinels so substring queries
 *        cannot falsely match across adjacent field boundaries.
 */
std::string build_lower_search_blob(const CachedTrackAMessage& msg) {
  // Never index recalled tombstones or ciphertext that failed decryption.
  if (msg.is_recalled || !msg.decrypted_ok) {
    return {};
  }
  size_t approx = msg.content.body.size() + 1U;
  for (const auto& att : msg.content.attachments) {
    approx += att.filename.size() + 1U;
  }
  if (msg.content.forward_origin.has_value()) {
    approx += msg.content.forward_origin->origin_sender_hint.size() + 1U;
  }
  std::string blob;
  blob.reserve(approx);
  append_lower_ascii(blob, msg.content.body);
  for (const auto& att : msg.content.attachments) {
    blob.push_back('\0');
    append_lower_ascii(blob, att.filename);
  }
  if (msg.content.forward_origin.has_value()) {
    blob.push_back('\0');
    append_lower_ascii(blob, msg.content.forward_origin->origin_sender_hint);
  }
  return blob;
}

void remove_reply_dependent(std::unordered_map<std::string, std::vector<uint64_t>>& reply_deps,
                            const std::string& parent_msg_id,
                            uint64_t child_seq) {
  if (parent_msg_id.empty()) return;
  auto it = reply_deps.find(parent_msg_id);
  if (it == reply_deps.end()) return;
  auto& vec = it->second;
  vec.erase(std::remove(vec.begin(), vec.end(), child_seq), vec.end());
  if (vec.empty()) {
    reply_deps.erase(it);
  }
}

}  // namespace

LocalMessageSearchIndex::LocalMessageSearchIndex(size_t max_messages_per_chat)
    : max_messages_per_chat_(std::max<size_t>(1U, max_messages_per_chat)) {}

bool LocalMessageSearchIndex::upsert_message(CachedTrackAMessage msg) {
  // Structural Track B isolation: only Track A (`c_<uuidv7>`) chats and valid
  // `m_<uuidv7>` messages with a positive server sequence number may be indexed.
  if (!PrefixedUuidV7::parse_expecting(msg.chat_id, EntityPrefix::ChatA).has_value()) {
    return false;
  }
  if (!PrefixedUuidV7::parse_expecting(msg.message_id, EntityPrefix::Message).has_value()) {
    return false;
  }
  if (msg.chat_seq == 0) {
    return false;
  }

  // Precompute the lowercase search blob outside the mutex to minimize lock hold time.
  IndexedMessageEntry entry;
  entry.lower_search_blob = build_lower_search_blob(msg);
  entry.msg = std::move(msg);

  std::lock_guard<std::mutex> lock(mutex_);
  auto& bucket = chats_[entry.msg.chat_id];
  const uint64_t seq = entry.msg.chat_seq;

  // Clean up stale secondary-index entries if overwriting an existing chat_seq.
  if (const auto existing = bucket.by_seq.find(seq); existing != bucket.by_seq.end()) {
    if (existing->second.msg.message_id != entry.msg.message_id) {
      bucket.id_to_seq.erase(existing->second.msg.message_id);
    }
    if (existing->second.msg.reply_to_message_id != entry.msg.reply_to_message_id) {
      remove_reply_dependent(bucket.reply_dependents, existing->second.msg.reply_to_message_id, seq);
    }
  }

  // Register reverse dependency so recalling the parent message updates this child's quote.
  if (!entry.msg.reply_to_message_id.empty()) {
    auto& deps = bucket.reply_dependents[entry.msg.reply_to_message_id];
    if (std::find(deps.begin(), deps.end(), seq) == deps.end()) {
      deps.push_back(seq);
    }
  }

  bucket.id_to_seq[entry.msg.message_id] = seq;
  bucket.by_seq[seq] = std::move(entry);

  // Enforce bounded per-chat RAM retention by evicting the lowest chat_seq entries first
  // and keeping secondary id/reply indices synchronized.
  while (bucket.by_seq.size() > max_messages_per_chat_) {
    const auto oldest = bucket.by_seq.begin();
    const uint64_t evicted_seq = oldest->first;
    bucket.id_to_seq.erase(oldest->second.msg.message_id);
    bucket.reply_dependents.erase(oldest->second.msg.message_id);
    remove_reply_dependent(
        bucket.reply_dependents, oldest->second.msg.reply_to_message_id, evicted_seq);
    bucket.by_seq.erase(oldest);
  }
  return true;
}

bool LocalMessageSearchIndex::mark_recalled(std::string_view chat_id,
                                            std::string_view message_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto chat_it = chats_.find(std::string(chat_id));
  if (chat_it == chats_.end()) return false;
  auto& bucket = chat_it->second;

  bool updated = false;
  const std::string mid(message_id);
  if (const auto id_it = bucket.id_to_seq.find(mid); id_it != bucket.id_to_seq.end()) {
    if (const auto seq_it = bucket.by_seq.find(id_it->second); seq_it != bucket.by_seq.end()) {
      auto& msg = seq_it->second.msg;
      msg.is_recalled = true;
      msg.decrypted_ok = false;
      msg.content = shared::protocol::StructuredMessageContent{};
      msg.reactions.clear();
      seq_it->second.lower_search_blob.clear();
      updated = true;
    }
  }

  // Cascade recall tombstone into any cached messages that quoted this message,
  // wiping their cached reply_quote preview immediately.
  if (const auto dep_it = bucket.reply_dependents.find(mid);
      dep_it != bucket.reply_dependents.end()) {
    for (const uint64_t child_seq : dep_it->second) {
      if (const auto child_it = bucket.by_seq.find(child_seq); child_it != bucket.by_seq.end()) {
        child_it->second.msg.reply_target_recalled = true;
        child_it->second.msg.content.reply_quote.reset();
      }
    }
  }
  return updated;
}

bool LocalMessageSearchIndex::apply_reaction_update(std::string_view chat_id,
                                                    std::string_view message_id,
                                                    std::string_view emoji,
                                                    std::string_view principal_id,
                                                    bool added) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto chat_it = chats_.find(std::string(chat_id));
  if (chat_it == chats_.end()) return false;
  auto& bucket = chat_it->second;

  const auto id_it = bucket.id_to_seq.find(std::string(message_id));
  if (id_it == bucket.id_to_seq.end()) return false;
  const auto seq_it = bucket.by_seq.find(id_it->second);
  if (seq_it == bucket.by_seq.end() || seq_it->second.msg.is_recalled) return false;

  auto& msg = seq_it->second.msg;
  auto r_it = std::find_if(msg.reactions.begin(), msg.reactions.end(),
                           [&](const CachedMessageReaction& r) { return r.emoji == emoji; });
  if (added) {
    if (r_it == msg.reactions.end()) {
      msg.reactions.push_back(
          CachedMessageReaction{std::string(emoji), {std::string(principal_id)}});
    } else if (std::find(r_it->principal_ids.begin(), r_it->principal_ids.end(), principal_id) ==
               r_it->principal_ids.end()) {
      r_it->principal_ids.emplace_back(principal_id);
    }
  } else if (r_it != msg.reactions.end()) {
    auto& pids = r_it->principal_ids;
    pids.erase(std::remove(pids.begin(), pids.end(), principal_id), pids.end());
    if (pids.empty()) {
      msg.reactions.erase(r_it);
    }
  }
  return true;
}

std::vector<CachedTrackAMessage> LocalMessageSearchIndex::list_chat_messages(
    std::string_view chat_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<CachedTrackAMessage> out;
  const auto it = chats_.find(std::string(chat_id));
  if (it == chats_.end()) return out;
  out.reserve(it->second.by_seq.size());
  for (const auto& [seq, entry] : it->second.by_seq) {
    out.push_back(entry.msg);
  }
  return out;
}

std::optional<CachedTrackAMessage> LocalMessageSearchIndex::find_message(
    std::string_view chat_id,
    std::string_view message_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = chats_.find(std::string(chat_id));
  if (it == chats_.end()) return std::nullopt;
  const auto id_it = it->second.id_to_seq.find(std::string(message_id));
  if (id_it == it->second.id_to_seq.end()) return std::nullopt;
  const auto seq_it = it->second.by_seq.find(id_it->second);
  if (seq_it == it->second.by_seq.end()) return std::nullopt;
  return seq_it->second.msg;
}

std::vector<CachedTrackAMessage> LocalMessageSearchIndex::search(
    std::string_view query,
    std::optional<std::string_view> chat_id_filter,
    size_t limit) const {
  std::vector<CachedTrackAMessage> results;
  if (query.empty()) return results;
  const size_t clamped_limit = std::clamp<size_t>(limit, 1U, 200U);
  const std::string needle = to_lower_ascii(query);

  std::lock_guard<std::mutex> lock(mutex_);
  auto scan_chat = [&](const ChatIndexBucket& bucket) {
    for (const auto& [seq, entry] : bucket.by_seq) {
      if (entry.msg.is_recalled || !entry.msg.decrypted_ok) continue;
      if (entry.lower_search_blob.find(needle) != std::string::npos) {
        results.push_back(entry.msg);
      }
    }
  };

  if (chat_id_filter.has_value() && !chat_id_filter->empty()) {
    const auto it = chats_.find(std::string(*chat_id_filter));
    if (it != chats_.end()) {
      scan_chat(it->second);
    }
  } else {
    for (const auto& [cid, bucket] : chats_) {
      scan_chat(bucket);
    }
  }

  std::sort(results.begin(), results.end(),
            [](const CachedTrackAMessage& a, const CachedTrackAMessage& b) {
              if (a.created_at_ms != b.created_at_ms) return a.created_at_ms > b.created_at_ms;
              return a.chat_seq > b.chat_seq;
            });
  if (results.size() > clamped_limit) {
    results.resize(clamped_limit);
  }
  return results;
}

bool LocalMessageSearchIndex::set_draft(std::string_view chat_id, std::string text) {
  // Structural Track B isolation: refuse to cache drafts for non-Track-A (e.g. s_*) IDs.
  if (!PrefixedUuidV7::parse_expecting(chat_id, EntityPrefix::ChatA).has_value()) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  if (text.empty()) {
    drafts_.erase(std::string(chat_id));
  } else {
    drafts_[std::string(chat_id)] = std::move(text);
  }
  return true;
}

std::string LocalMessageSearchIndex::get_draft(std::string_view chat_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = drafts_.find(std::string(chat_id));
  return it != drafts_.end() ? it->second : std::string{};
}

std::vector<std::pair<std::string, std::string>> LocalMessageSearchIndex::export_drafts() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<std::pair<std::string, std::string>> out;
  out.reserve(drafts_.size());
  for (const auto& [cid, text] : drafts_) {
    out.emplace_back(cid, text);
  }
  return out;
}

void LocalMessageSearchIndex::clear_chat(std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  chats_.erase(std::string(chat_id));
}

void LocalMessageSearchIndex::purge_chat(std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string cid(chat_id);
  chats_.erase(cid);
  drafts_.erase(cid);
}

size_t LocalMessageSearchIndex::count_chat_messages(std::string_view chat_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = chats_.find(std::string(chat_id));
  return it == chats_.end() ? 0U : it->second.by_seq.size();
}

void LocalMessageSearchIndex::clear_all() {
  std::lock_guard<std::mutex> lock(mutex_);
  chats_.clear();
  drafts_.clear();
}

}  // namespace teleneko::client::storage

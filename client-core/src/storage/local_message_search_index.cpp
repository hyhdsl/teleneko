/**
 * @file local_message_search_index.cpp
 * @brief Implementation of the client-side Track A decrypted message cache, search index, and drafts.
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

bool contains_case_insensitive(std::string_view haystack, std::string_view needle_lower) {
  if (needle_lower.empty()) return false;
  const std::string hay_lower = to_lower_ascii(haystack);
  return hay_lower.find(needle_lower) != std::string::npos;
}

}  // namespace

LocalMessageSearchIndex::LocalMessageSearchIndex(size_t max_messages_per_chat)
    : max_messages_per_chat_(std::max<size_t>(1U, max_messages_per_chat)) {}

bool LocalMessageSearchIndex::upsert_message(CachedTrackAMessage msg) {
  if (!PrefixedUuidV7::parse_expecting(msg.chat_id, EntityPrefix::ChatA).has_value()) {
    return false;
  }
  if (!PrefixedUuidV7::parse_expecting(msg.message_id, EntityPrefix::Message).has_value()) {
    return false;
  }
  if (msg.chat_seq == 0) {
    return false;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  auto& seq_map = chats_[msg.chat_id];
  seq_map[msg.chat_seq] = std::move(msg);
  while (seq_map.size() > max_messages_per_chat_) {
    seq_map.erase(seq_map.begin());
  }
  return true;
}

bool LocalMessageSearchIndex::mark_recalled(std::string_view chat_id,
                                            std::string_view message_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto chat_it = chats_.find(std::string(chat_id));
  if (chat_it == chats_.end()) return false;

  bool updated = false;
  for (auto& [seq, msg] : chat_it->second) {
    if (msg.message_id == message_id) {
      msg.is_recalled = true;
      msg.decrypted_ok = false;
      msg.content = shared::protocol::StructuredMessageContent{};
      msg.reactions.clear();
      updated = true;
    } else if (msg.reply_to_message_id == message_id) {
      msg.reply_target_recalled = true;
      msg.content.reply_quote.reset();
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

  for (auto& [seq, msg] : chat_it->second) {
    if (msg.message_id != message_id || msg.is_recalled) continue;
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
  return false;
}

std::vector<CachedTrackAMessage> LocalMessageSearchIndex::list_chat_messages(
    std::string_view chat_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<CachedTrackAMessage> out;
  const auto it = chats_.find(std::string(chat_id));
  if (it == chats_.end()) return out;
  out.reserve(it->second.size());
  for (const auto& [seq, msg] : it->second) {
    out.push_back(msg);
  }
  return out;
}

std::optional<CachedTrackAMessage> LocalMessageSearchIndex::find_message(
    std::string_view chat_id,
    std::string_view message_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = chats_.find(std::string(chat_id));
  if (it == chats_.end()) return std::nullopt;
  for (const auto& [seq, msg] : it->second) {
    if (msg.message_id == message_id) return msg;
  }
  return std::nullopt;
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
  auto scan_chat = [&](const std::map<uint64_t, CachedTrackAMessage>& seq_map) {
    for (const auto& [seq, msg] : seq_map) {
      if (msg.is_recalled || !msg.decrypted_ok) continue;
      bool matched = contains_case_insensitive(msg.content.body, needle);
      if (!matched) {
        for (const auto& att : msg.content.attachments) {
          if (contains_case_insensitive(att.filename, needle)) {
            matched = true;
            break;
          }
        }
      }
      if (!matched && msg.content.forward_origin.has_value()) {
        matched = contains_case_insensitive(msg.content.forward_origin->origin_sender_hint, needle);
      }
      if (matched) {
        results.push_back(msg);
      }
    }
  };

  if (chat_id_filter.has_value() && !chat_id_filter->empty()) {
    const auto it = chats_.find(std::string(*chat_id_filter));
    if (it != chats_.end()) {
      scan_chat(it->second);
    }
  } else {
    for (const auto& [cid, seq_map] : chats_) {
      scan_chat(seq_map);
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

void LocalMessageSearchIndex::clear_all() {
  std::lock_guard<std::mutex> lock(mutex_);
  chats_.clear();
  drafts_.clear();
}

}  // namespace teleneko::client::storage

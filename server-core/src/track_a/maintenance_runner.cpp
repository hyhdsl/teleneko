/**
 * @file maintenance_runner.cpp
 * @brief Implementation of periodic Track A retention pruning, CAS GC, and auto Merkle checkpointing.
 */
#include "teleneko/server/track_a/maintenance_runner.hpp"

#include <array>
#include <vector>

#include "teleneko/server/policy/retention_policy_engine.hpp"

namespace teleneko::server::track_a {

TrackAMaintenanceRunner::TrackAMaintenanceRunner(storage::ITrackAStore& store,
                                                 TrackAChatService& track_a,
                                                 CasMediaStorage& cas_media)
    : store_(store), track_a_(track_a), cas_media_(cas_media) {}

MaintenanceRunReport TrackAMaintenanceRunner::run_once(int64_t now_ms) {
  MaintenanceRunReport report;
  const auto pol = store_.get_policy();
  if (!pol.ok()) {
    return report;
  }
  const policy::RetentionPolicyConfig ret_cfg{
      pol.value->default_retention_days, pol.value->max_retention_days};

  // Keyset-paginate across ALL Track A chats (ST-5) and strictly skip soft-archived chats (ST-8).
  std::string cursor_chat_id;
  while (true) {
    const auto chats_res = store_.list_all_chats_page(cursor_chat_id, chat_page_size_);
    if (!chats_res.ok() || chats_res.value->empty()) {
      break;
    }

    for (const auto& chat : *chats_res.value) {
      if (chat.status == "archived") {
        ++report.archived_chats_skipped;
        continue;
      }
      ++report.chats_scanned;

      // 1. Prune expired messages strictly older than effective_cutoff_ms.
      //    Never touches messages_retained or RECALLED_RETAINED media refs (BD-6).
      const int64_t cutoff_ms = policy::RetentionPolicyEngine::compute_effective_cutoff_ms(
          now_ms, ret_cfg, chat.retention_days_override);
      const auto pruned = store_.prune_expired_messages(chat.chat_id, cutoff_ms);
      if (pruned.ok()) {
        report.pruned_messages += *pruned.value;
      }

      // 2. Seal a signed Merkle checkpoint for any new uncheckpointed messages in this chat.
      uint64_t last_ckpt_end = 0;
      const auto latest_ckpt = store_.latest_checkpoint(chat.chat_id);
      if (latest_ckpt.ok() && latest_ckpt.value->has_value()) {
        last_ckpt_end = (*latest_ckpt.value)->range_end_seq;
      }
      const auto page = store_.fetch_sync_page(chat.chat_id, last_ckpt_end, 0, 500);
      if (page.ok() && !page.value->items.empty()) {
        std::vector<std::array<uint8_t, 32>> leaves;
        leaves.reserve(page.value->items.size());
        const uint64_t start_seq = page.value->items.front().message.chat_seq;
        const uint64_t end_seq = page.value->items.back().message.chat_seq;
        for (const auto& item : page.value->items) {
          if (item.message.is_recalled && item.recall_tombstone.has_value()) {
            leaves.push_back(item.recall_tombstone->tombstone_leaf_hash);
          } else {
            leaves.push_back(item.message.merkle_leaf_hash);
          }
        }
        const auto ckpt = track_a_.create_signed_checkpoint(
            chat.chat_id, start_seq, end_seq, leaves, now_ms);
        if (ckpt.ok()) {
          ++report.checkpoints_created;
        }
      }
    }

    if (chats_res.value->size() < chat_page_size_) {
      break;
    }
    cursor_chat_id = chats_res.value->back().chat_id;
  }

  // 3. Physically unlink any CAS media blobs whose grace window elapsed and have zero refs.
  const auto gc = cas_media_.prune_unreferenced_blobs(256, now_ms);
  if (gc.ok()) {
    report.pruned_media_blobs = *gc.value;
  }

  // 4. Evict expired or revoked guest leases from active chats and purge stale lease rows.
  const auto pruned_guests = store_.prune_expired_guest_leases(now_ms);
  if (pruned_guests.ok()) {
    report.pruned_guest_leases = *pruned_guests.value;
  }
  return report;
}

}  // namespace teleneko::server::track_a

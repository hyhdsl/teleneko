#include <gtest/gtest.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/merkle_hash_tree.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace {

using namespace teleneko::server::auth;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::identity;
using namespace teleneko::shared::protocol;

std::string load_sqlite_schema() {
  const std::filesystem::path p =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
  std::ifstream ifs(p);
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

TrackAMessageRecord make_signed_msg(const std::string& chat_id,
                                    const std::string& sender_id,
                                    const Ed25519KeyPair& kp,
                                    int64_t ts_ms,
                                    bool mentions_all = false) {
  TrackAMessageRecord m;
  m.message_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  m.chat_id = chat_id;
  m.sender_id = sender_id;
  m.epoch = 1;
  m.created_at_ms = ts_ms;
  m.ciphertext = {1, 2, 3, 4};
  m.content_nonce.assign(24, 0x11);
  m.wrapped_dek_group.assign(48, 0x22);
  m.group_wrap_nonce.assign(24, 0x33);
  m.wrapped_dek_audit.assign(92, 0x44);
  m.audit_key_version = 1;
  m.mention_all = mentions_all;
  const auto pre = canonical_track_a_message_payload(
      m.chat_id, m.message_id, m.sender_id, m.sender_device_id, m.epoch, m.created_at_ms,
      m.ciphertext, m.content_nonce, m.wrapped_dek_group, m.group_wrap_nonce,
      m.wrapped_dek_audit, m.audit_key_version, m.media_sha256_refs);
  m.sig_sender = *ed25519_sign(pre, kp.secret_key);
  return m;
}

TEST(CoreConcurrencyStressTest, AuditChainMentionAllQuotaAndInviteAtomicityUnderContention) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_conc_test_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  const auto db_path = tmp / "conc.db";

  SqliteTrackAStore store(db_path.string());
  ASSERT_TRUE(store.is_open());
  ASSERT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());

  const int64_t t0 = 1'700'000'000'000LL;
  const auto tak_kp = X25519KeyPair::generate();
  ServerPolicyRecord pol;
  pol.guest_enabled = false;
  pol.guest_ttl_sec = 3600;
  pol.default_retention_days = 30;
  pol.max_retention_days = 90;
  pol.mention_all_daily_limit = 3;
  pol.self_recall_window_sec = 120;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = tak_kp.public_key;
  pol.updated_at_ms = t0;
  ASSERT_TRUE(store.upsert_policy(pol).ok());

  const std::string owner_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string member_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const auto owner_kp = Ed25519KeyPair::generate();
  const auto member_kp = Ed25519KeyPair::generate();

  UserRecord owner_u;
  owner_u.user_id = owner_id;
  owner_u.username = "conc_owner";
  owner_u.password_hash = "unused";
  owner_u.identity_ed25519_pub = owner_kp.public_key;
  owner_u.created_at_ms = t0;
  ASSERT_TRUE(store.create_user(owner_u).ok());

  UserRecord member_u;
  member_u.user_id = member_id;
  member_u.username = "conc_member";
  member_u.password_hash = "unused";
  member_u.identity_ed25519_pub = member_kp.public_key;
  member_u.created_at_ms = t0;
  ASSERT_TRUE(store.create_user(member_u).ok());

  ASSERT_TRUE(store.create_chat(ChatRecord{chat_id, "group", "StressGroup", 1, std::nullopt,
                                           std::nullopt, {}, {}, t0})
                  .ok());
  ASSERT_TRUE(store.upsert_chat_member(ChatMemberRecord{
                  chat_id, owner_id, ChatRole::Owner, default_permission_mask(ChatRole::Owner),
                  1, "active", {}, t0})
                  .ok());
  ASSERT_TRUE(store.upsert_chat_member(ChatMemberRecord{
                  chat_id, member_id, ChatRole::Member, default_permission_mask(ChatRole::Member),
                  1, "active", {}, t0})
                  .ok());

  TrackAChatService svc(store, Ed25519KeyPair::generate());

  // 1. Concurrent @all sends from 8 threads against mention_all_daily_limit = 3
  {
    std::atomic<int> ok_count{0};
    std::atomic<int> rate_limited_count{0};
    std::vector<std::thread> workers;
    workers.reserve(8);
    for (int i = 0; i < 8; ++i) {
      workers.emplace_back([&, i]() {
        auto m = make_signed_msg(chat_id, owner_id, owner_kp, t0 + 100 + i, /*mentions_all=*/true);
        const auto res = svc.send_message(m, t0 + 100 + i);
        if (res.ok()) {
          ok_count.fetch_add(1);
        } else if (res.status.code == ProtocolErrorCode::RateLimited) {
          rate_limited_count.fetch_add(1);
        }
      });
    }
    for (auto& w : workers) w.join();
    EXPECT_EQ(ok_count.load(), 3);
    EXPECT_EQ(rate_limited_count.load(), 5);
  }

  // 2. Concurrent audit-emitting ops (8 threads x 5 rename_chat calls = 40 concurrent audit entries)
  {
    std::atomic<int> ok_renames{0};
    std::vector<std::thread> workers;
    workers.reserve(8);
    for (int t = 0; t < 8; ++t) {
      workers.emplace_back([&, t]() {
        for (int k = 0; k < 5; ++k) {
          const std::string title = "Stress-" + std::to_string(t) + "-" + std::to_string(k);
          if (svc.rename_chat(chat_id, owner_id, title, t0 + 1000 + t * 10 + k).ok()) {
            ok_renames.fetch_add(1);
          }
        }
      });
    }
    for (auto& w : workers) w.join();
    EXPECT_EQ(ok_renames.load(), 40);

    // Verify tamper-evident SHA-256 hash chain across ALL audit_logs entries:
    // 1. Every entry's entry_hash matches Canonical("teleneko.v1.audit.log").
    // 2. prev_log_hash -> entry_hash forms a single unbroken linear chain (no forks, no orphans)
    //    even when concurrent callers supply slightly out-of-order timestamps.
    const auto logs = store.list_audit_logs(500);
    ASSERT_TRUE(logs.ok());
    ASSERT_GE(logs.value->size(), 40U);
    std::map<std::array<uint8_t, 32>, std::array<uint8_t, 32>> next_by_prev;
    for (const auto& rec : *logs.value) {
      CanonicalSerializer ser("teleneko.v1.audit.log");
      ser.write_string(rec.audit_id);
      ser.write_string(rec.actor_id);
      ser.write_string(rec.actor_kind);
      ser.write_string(rec.action_type);
      ser.write_string(rec.target_chat_id.value_or(""));
      ser.write_string(rec.target_entity_id.value_or(""));
      ser.write_string(rec.metadata_json);
      ser.write_fixed_bytes(rec.prev_log_hash);
      ser.write_i64(rec.created_at_ms);
      const auto computed = sha256_digest(ser.span());
      EXPECT_EQ(rec.entry_hash, computed) << "Tampered entry_hash at audit_id=" << rec.audit_id;
      const auto [it, inserted] = next_by_prev.emplace(rec.prev_log_hash, rec.entry_hash);
      EXPECT_TRUE(inserted) << "Fork detected in audit hash chain at audit_id=" << rec.audit_id;
    }
    std::array<uint8_t, 32> cursor{};
    size_t walked = 0;
    for (auto it = next_by_prev.find(cursor); it != next_by_prev.end();
         it = next_by_prev.find(cursor)) {
      cursor = it->second;
      ++walked;
    }
    EXPECT_EQ(walked, logs.value->size());
  }

  // 3. Concurrent invite token registration (8 threads competing for max_uses = 3)
  {
    AuthenticationService auth(store);
    const auto issued = auth.issue_invite_token(owner_id, 3, 3600, "conc-invite", t0 + 2000);
    ASSERT_TRUE(issued.ok()) << issued.status.message;

    std::atomic<int> reg_ok{0};
    std::atomic<int> reg_rejected{0};
    std::vector<std::thread> workers;
    workers.reserve(8);
    for (int i = 0; i < 8; ++i) {
      workers.emplace_back([&, i]() {
        const auto s_kp = Ed25519KeyPair::generate();
        const auto d_kp = X25519KeyPair::generate();
        const auto r = auth.register_user_with_invite(
            issued.value->plaintext_token, "invitee_" + std::to_string(i), "ValidPass#2026",
            "dev-" + std::to_string(i), s_kp.public_key, d_kp.public_key, t0 + 2100 + i);
        if (r.ok()) {
          reg_ok.fetch_add(1);
        } else {
          reg_rejected.fetch_add(1);
        }
      });
    }
    for (auto& w : workers) w.join();
    EXPECT_EQ(reg_ok.load(), 3);
    EXPECT_EQ(reg_rejected.load(), 5);
  }

  // 4. Concurrent reactions + sync_messages reads
  {
    auto seed_msg = make_signed_msg(chat_id, owner_id, owner_kp, t0 + 3000, false);
    const std::string target_msg_id = seed_msg.message_id;
    ASSERT_TRUE(svc.send_message(seed_msg, t0 + 3000).ok());

    std::atomic<int> sync_errors{0};
    std::vector<std::thread> workers;
    const std::vector<std::string> emojis = {"👍", "❤️", "😂", "🔥", "🎉", "🚀"};
    for (size_t i = 0; i < emojis.size(); ++i) {
      workers.emplace_back([&, i]() {
        for (int k = 0; k < 4; ++k) {
          (void)svc.toggle_reaction(chat_id, target_msg_id, member_id, emojis[i], (k % 2 == 0),
                                    t0 + 3100 + static_cast<int64_t>(i) * 10 + k);
        }
      });
    }
    for (int r = 0; r < 2; ++r) {
      workers.emplace_back([&, r]() {
        for (int k = 0; k < 10; ++k) {
          const auto sync = svc.sync_messages(chat_id, owner_id, 0, 50, t0 + 3200 + r * 20 + k);
          if (!sync.ok()) {
            sync_errors.fetch_add(1);
          }
        }
      });
    }
    for (auto& w : workers) w.join();
    EXPECT_EQ(sync_errors.load(), 0);
  }

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

}  // namespace

-- teleneko Track A initial schema (SQLite3 dialect)
-- Track B (s_<uuidv7>) intentionally has ZERO tables in this database.

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  checksum_sha256 TEXT NOT NULL CHECK (length(checksum_sha256) = 64),
  applied_at_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS server_policies (
  policy_id INTEGER PRIMARY KEY CHECK (policy_id = 1),
  guest_enabled INTEGER NOT NULL DEFAULT 0 CHECK (guest_enabled IN (0, 1)),
  guest_ttl_sec INTEGER NOT NULL DEFAULT 3600 CHECK (guest_ttl_sec > 0),
  default_retention_days INTEGER NOT NULL DEFAULT 90 CHECK (default_retention_days > 0),
  max_retention_days INTEGER NOT NULL DEFAULT 365 CHECK (max_retention_days >= default_retention_days),
  active_audit_key_version INTEGER NOT NULL DEFAULT 1 CHECK (active_audit_key_version >= 1),
  active_tak_pub BLOB NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  mention_all_daily_limit INTEGER NOT NULL DEFAULT 3 CHECK (mention_all_daily_limit >= 0),
  self_recall_window_sec INTEGER NOT NULL DEFAULT 120 CHECK (self_recall_window_sec >= 0),
  audit_policy_mode TEXT NOT NULL DEFAULT 'single' CHECK (audit_policy_mode IN ('single', 'any_of_n', 'all_of_n')),
  audit_auditors_json TEXT NOT NULL DEFAULT '[]',
  audit_retention_days INTEGER NOT NULL DEFAULT 0 CHECK (audit_retention_days >= 0)
) STRICT;

CREATE TABLE IF NOT EXISTS audit_key_history (
  audit_key_version INTEGER PRIMARY KEY CHECK (audit_key_version >= 1),
  mode TEXT NOT NULL CHECK (mode IN ('single', 'any_of_n', 'all_of_n')),
  auditors_json TEXT NOT NULL,
  activated_at_ms INTEGER NOT NULL,
  retired_at_ms INTEGER
) STRICT;

CREATE TABLE IF NOT EXISTS users (
  user_id TEXT PRIMARY KEY CHECK (user_id LIKE 'u_%'),
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  identity_ed25519_pub BLOB NOT NULL,
  totp_secret_enc BLOB,
  totp_enabled INTEGER NOT NULL DEFAULT 0 CHECK (totp_enabled IN (0, 1)),
  totp_last_step INTEGER NOT NULL DEFAULT 0,
  recovery_codes_hash_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'locked')),
  created_at_ms INTEGER NOT NULL,
  display_name TEXT NOT NULL DEFAULT '',
  avatar_sha256 TEXT NOT NULL DEFAULT '',
  bio TEXT NOT NULL DEFAULT '',
  gpg_key_fingerprint TEXT NOT NULL DEFAULT '',
  gpg_public_key_armored TEXT NOT NULL DEFAULT '',
  dm_policy TEXT NOT NULL DEFAULT 'everyone' CHECK (dm_policy IN ('everyone', 'shared_chat_only', 'nobody'))
) STRICT;
CREATE INDEX IF NOT EXISTS idx_users_avatar ON users(avatar_sha256);

CREATE TABLE IF NOT EXISTS devices (
  device_id TEXT PRIMARY KEY CHECK (device_id LIKE 'd_%'),
  user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  device_name TEXT NOT NULL,
  sign_ed25519_pub BLOB NOT NULL,
  dh_x25519_pub BLOB NOT NULL,
  revoked_at_ms INTEGER,
  last_seen_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  endorsed_by_device_id TEXT NOT NULL DEFAULT '',
  endorsement_sig BLOB NOT NULL DEFAULT X'',
  endorsed_at_ms INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX IF NOT EXISTS idx_devices_user_active ON devices(user_id, revoked_at_ms);

CREATE TABLE IF NOT EXISTS guest_leases (
  guest_id TEXT PRIMARY KEY CHECK (guest_id LIKE 'g_%'),
  display_name TEXT NOT NULL,
  ephemeral_ed25519_pub BLOB NOT NULL,
  ephemeral_x25519_pub BLOB,
  issued_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS idx_guest_leases_expires ON guest_leases(expires_at_ms);

CREATE TABLE IF NOT EXISTS chats (
  chat_id TEXT PRIMARY KEY CHECK (chat_id LIKE 'c_%'),
  chat_type TEXT NOT NULL CHECK (chat_type IN ('direct', 'group', 'public_channel', 'private_room')),
  title TEXT NOT NULL,
  current_epoch INTEGER NOT NULL DEFAULT 1 CHECK (current_epoch >= 1),
  retention_days_override INTEGER CHECK (retention_days_override IS NULL OR retention_days_override > 0),
  announcement_id TEXT,
  announcement_blob BLOB,
  announcement_sig BLOB,
  created_at_ms INTEGER NOT NULL,
  slow_mode_max_msgs_per_min INTEGER NOT NULL DEFAULT 0 CHECK (slow_mode_max_msgs_per_min >= 0),
  mention_all_daily_limit_override INTEGER CHECK (mention_all_daily_limit_override IS NULL OR mention_all_daily_limit_override >= 0),
  allow_guests_override INTEGER CHECK (allow_guests_override IS NULL OR allow_guests_override IN (0, 1)),
  allow_media_upload INTEGER NOT NULL DEFAULT 1 CHECK (allow_media_upload IN (0, 1)),
  allow_member_invite INTEGER NOT NULL DEFAULT 0 CHECK (allow_member_invite IN (0, 1)),
  extra_policy_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
  archived_at_ms INTEGER,
  needs_epoch_rotation INTEGER NOT NULL DEFAULT 0 CHECK (needs_epoch_rotation IN (0, 1))
) STRICT;

CREATE TABLE IF NOT EXISTS chat_members (
  chat_id TEXT NOT NULL REFERENCES chats(chat_id) ON DELETE CASCADE,
  principal_id TEXT NOT NULL CHECK (principal_id LIKE 'u_%' OR principal_id LIKE 'g_%'),
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'moderator', 'member', 'guest')),
  permission_mask INTEGER NOT NULL DEFAULT 0,
  joined_epoch INTEGER NOT NULL DEFAULT 1,
  join_state TEXT NOT NULL DEFAULT 'active' CHECK (join_state IN ('pending', 'active', 'kicked', 'left')),
  wrapped_epoch_key_for_devices BLOB,
  last_read_seq INTEGER NOT NULL DEFAULT 0,
  updated_at_ms INTEGER NOT NULL,
  muted_until_ms INTEGER NOT NULL DEFAULT 0,
  notifications_muted_until_ms INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (chat_id, principal_id),
  CHECK (NOT (principal_id LIKE 'g_%' AND role IN ('owner', 'admin', 'moderator')))
) STRICT;
CREATE INDEX IF NOT EXISTS idx_chat_members_principal ON chat_members(principal_id, join_state);

CREATE TABLE IF NOT EXISTS messages (
  message_id TEXT PRIMARY KEY CHECK (message_id LIKE 'm_%'),
  chat_id TEXT NOT NULL REFERENCES chats(chat_id) ON DELETE CASCADE,
  chat_seq INTEGER NOT NULL,
  sender_id TEXT NOT NULL CHECK (sender_id LIKE 'u_%' OR sender_id LIKE 'g_%'),
  sender_device_id TEXT,
  epoch INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  is_recalled INTEGER NOT NULL DEFAULT 0 CHECK (is_recalled IN (0, 1)),
  ciphertext BLOB,
  content_nonce BLOB,
  wrapped_dek_group BLOB,
  group_wrap_nonce BLOB,
  wrapped_dek_audit BLOB,
  audit_key_version INTEGER NOT NULL,
  sig_sender BLOB NOT NULL,
  merkle_leaf_hash BLOB NOT NULL,
  reply_to_message_id TEXT,
  mentioned_principal_ids_json TEXT NOT NULL DEFAULT '[]',
  mention_all INTEGER NOT NULL DEFAULT 0 CHECK (mention_all IN (0, 1)),
  UNIQUE (chat_id, chat_seq)
) STRICT;

CREATE TABLE IF NOT EXISTS mention_all_daily_usage (
  chat_id TEXT NOT NULL REFERENCES chats(chat_id) ON DELETE CASCADE,
  sender_id TEXT NOT NULL CHECK (sender_id LIKE 'u_%'),
  utc_day_index INTEGER NOT NULL,
  used_count INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0),
  updated_at_ms INTEGER NOT NULL,
  PRIMARY KEY (chat_id, sender_id, utc_day_index)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_messages_chat_created ON messages(chat_id, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_messages_chat_sender_created ON messages(chat_id, sender_id, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_messages_reply_target ON messages(reply_to_message_id) WHERE reply_to_message_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS recall_events (
  recall_event_id TEXT PRIMARY KEY CHECK (recall_event_id LIKE 'r_%'),
  chat_id TEXT NOT NULL REFERENCES chats(chat_id) ON DELETE CASCADE,
  target_message_id TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  actor_id TEXT NOT NULL CHECK (actor_id LIKE 'u_%'),
  actor_role TEXT NOT NULL CHECK (actor_role IN ('owner', 'admin', 'moderator', 'member')),
  reason_code INTEGER NOT NULL DEFAULT 0,
  recalled_at_ms INTEGER NOT NULL,
  tombstone_sig BLOB NOT NULL,
  tombstone_leaf_hash BLOB NOT NULL
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_recall_events_target ON recall_events(target_message_id);

CREATE TABLE IF NOT EXISTS messages_retained (
  message_id TEXT PRIMARY KEY CHECK (message_id LIKE 'm_%'),
  chat_id TEXT NOT NULL REFERENCES chats(chat_id) ON DELETE CASCADE,
  recall_event_id TEXT NOT NULL REFERENCES recall_events(recall_event_id) ON DELETE RESTRICT,
  sender_id TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  original_created_at_ms INTEGER NOT NULL,
  ciphertext BLOB NOT NULL,
  content_nonce BLOB NOT NULL,
  wrapped_dek_group BLOB NOT NULL,
  group_wrap_nonce BLOB NOT NULL,
  wrapped_dek_audit BLOB NOT NULL,
  audit_key_version INTEGER NOT NULL,
  sig_sender BLOB NOT NULL,
  merkle_leaf_hash BLOB NOT NULL,
  retained_at_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS idx_messages_retained_chat_time ON messages_retained(chat_id, retained_at_ms);

CREATE TABLE IF NOT EXISTS pinned_messages (
  chat_id TEXT NOT NULL REFERENCES chats(chat_id) ON DELETE CASCADE,
  message_id TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  pinned_by TEXT NOT NULL CHECK (pinned_by LIKE 'u_%'),
  pinned_flag INTEGER NOT NULL DEFAULT 1 CHECK (pinned_flag IN (0, 1)),
  pinned_at_ms INTEGER NOT NULL,
  PRIMARY KEY (chat_id, message_id)
) STRICT;

CREATE TABLE IF NOT EXISTS merkle_checkpoints (
  checkpoint_id TEXT PRIMARY KEY CHECK (checkpoint_id LIKE 'k_%'),
  chat_id TEXT NOT NULL REFERENCES chats(chat_id) ON DELETE CASCADE,
  checkpoint_seq INTEGER NOT NULL,
  epoch INTEGER NOT NULL,
  range_start_seq INTEGER NOT NULL,
  range_end_seq INTEGER NOT NULL,
  prev_checkpoint_hash BLOB NOT NULL,
  merkle_root BLOB NOT NULL,
  server_sig BLOB NOT NULL,
  created_at_ms INTEGER NOT NULL,
  UNIQUE (chat_id, checkpoint_seq)
) STRICT;

CREATE TABLE IF NOT EXISTS media_blobs (
  sha256_hex TEXT PRIMARY KEY CHECK (length(sha256_hex) = 64),
  size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
  storage_rel_path TEXT NOT NULL UNIQUE,
  mime_hint TEXT NOT NULL DEFAULT 'application/octet-stream',
  created_at_ms INTEGER NOT NULL,
  gc_eligible_after_ms INTEGER,
  uploader_user_id TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX IF NOT EXISTS idx_media_blobs_uploader ON media_blobs(uploader_user_id);

CREATE TABLE IF NOT EXISTS chat_media_refs (
  ref_id INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id TEXT NOT NULL REFERENCES chats(chat_id) ON DELETE CASCADE,
  message_id TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  sha256_hex TEXT NOT NULL REFERENCES media_blobs(sha256_hex) ON DELETE RESTRICT,
  epoch INTEGER NOT NULL,
  visibility_state TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (visibility_state IN ('ACTIVE', 'RECALLED_RETAINED', 'PURGEABLE')),
  created_at_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS idx_chat_media_refs_lookup ON chat_media_refs(chat_id, sha256_hex, visibility_state);
CREATE INDEX IF NOT EXISTS idx_chat_media_refs_blob ON chat_media_refs(sha256_hex, visibility_state);

CREATE TABLE IF NOT EXISTS audit_logs (
  audit_id TEXT PRIMARY KEY CHECK (audit_id LIKE 'a_%'),
  actor_id TEXT NOT NULL,
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('user', 'admin', 'bot', 'mcp', 'cli', 'system')),
  action_type TEXT NOT NULL,
  target_chat_id TEXT CHECK (target_chat_id IS NULL OR target_chat_id LIKE 'c_%'),
  target_entity_id TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  prev_log_hash BLOB NOT NULL,
  entry_hash BLOB NOT NULL,
  created_at_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at_ms);
CREATE INDEX IF NOT EXISTS idx_audit_logs_chat_created ON audit_logs(target_chat_id, created_at_ms) WHERE target_chat_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_created ON audit_logs(actor_id, created_at_ms);

CREATE TABLE IF NOT EXISTS invite_tokens (
  invite_id TEXT PRIMARY KEY CHECK (invite_id LIKE 'i_%'),
  token_hash_sha256 TEXT NOT NULL UNIQUE CHECK (length(token_hash_sha256) = 64),
  created_by TEXT NOT NULL,
  max_uses INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
  used_count INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0),
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  note TEXT NOT NULL DEFAULT '',
  created_at_ms INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS idx_invite_tokens_expires ON invite_tokens(expires_at_ms);

CREATE TABLE IF NOT EXISTS message_reactions (
  chat_id TEXT NOT NULL REFERENCES chats(chat_id) ON DELETE CASCADE,
  message_id TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  principal_id TEXT NOT NULL CHECK (principal_id LIKE 'u_%' OR principal_id LIKE 'g_%'),
  emoji TEXT NOT NULL CHECK (length(emoji) > 0 AND length(emoji) <= 32),
  created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (chat_id, message_id, principal_id, emoji)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_message_reactions_msg ON message_reactions(chat_id, message_id);

CREATE TABLE IF NOT EXISTS user_blocks (
  blocker_user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  blocked_user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (blocker_user_id, blocked_user_id),
  CHECK (blocker_user_id <> blocked_user_id)
) STRICT;

CREATE TABLE IF NOT EXISTS user_gpg_keys (
  user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL CHECK (length(fingerprint) IN (40, 64)),
  public_key_armored TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired', 'revoked')),
  created_at_ms INTEGER NOT NULL,
  retired_at_ms INTEGER,
  revoked_at_ms INTEGER,
  handover_from_fingerprint TEXT NOT NULL DEFAULT '',
  handover_sig_armored TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (user_id, fingerprint)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_user_gpg_keys_user_status ON user_gpg_keys(user_id, status);

CREATE TABLE IF NOT EXISTS checkpoint_key_rotations (
  key_version INTEGER PRIMARY KEY CHECK (key_version >= 2),
  old_ed25519_pub BLOB NOT NULL,
  new_ed25519_pub BLOB NOT NULL,
  valid_from_ms INTEGER NOT NULL,
  signed_by_old_key BLOB NOT NULL,
  created_at_ms INTEGER NOT NULL
) STRICT;

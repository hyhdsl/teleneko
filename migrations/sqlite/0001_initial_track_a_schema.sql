-- =============================================================================
-- teleneko Track A Initial Schema (SQLite3 Dialect — STRICT Tables, 22 Tables)
-- =============================================================================
-- Architectural & Security Invariants:
-- 1. Track B Zero-Table Isolation: Track B volatile 1-to-1 Double-Ratchet
--    sessions (s_<uuidv7>) intentionally have ZERO tables, columns, or indexes
--    in this database. All Track B state lives strictly in RAM.
-- 2. Foreign-Key & Referential Integrity: PRAGMA foreign_keys = ON enforces
--    cascading cleanup for chat/user ownership while ON DELETE RESTRICT guards
--    forensic retention rows (messages_retained -> recall_events) and CAS
--    objects (chat_media_refs -> media_blobs) against premature deletion.
-- 3. Dual-Key E2EE & Audit Retention: Message ciphertexts and DEK wraps
--    (group + offline auditor TAK) are stored opaquely; recalled messages move
--    their original envelope to messages_retained under recall_events while
--    live queries serve tombstones.
-- 4. Tamper-Evident Logs: merkle_checkpoints and audit_logs form SHA-256 hash
--    chains; checkpoint_key_rotations stores signed KEY-4 delegation certs.
-- 5. Identity, 2FA & OpenPGP: users, devices (with KEY-2 cross-endorsement),
--    guest_leases, invite_tokens, user_blocks, and user_gpg_keys (GPG-4 key
--    lifecycle history) enforce prefixed UUIDv7 CHECK constraints.
-- =============================================================================

-- Connection-level durability and referential integrity pragmas (WAL enables
-- concurrent readers alongside single-writer transactions).
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

-- -----------------------------------------------------------------------------
-- 1. Migration Tracking & Global L1 Tenant Policy
-- -----------------------------------------------------------------------------

-- Table 1/22: Tracks applied SQL migrations and their SHA-256 file checksums
-- to detect drift or tampered migration scripts at server boot.
CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  checksum_sha256 TEXT NOT NULL CHECK (length(checksum_sha256) = 64),
  applied_at_ms INTEGER NOT NULL
) STRICT;

-- Table 2/22: Singleton L1 tenant policy row (policy_id = 1) governing guest
-- leases, retention bounds, @all quotas, self-recall window, and active Track A
-- offline auditor policy ("single" | "any_of_n" | "all_of_n").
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

-- Table 3/22: Immutable versioned history of Track A audit key configurations
-- so offline auditors can resolve historical audit_key_version values.
CREATE TABLE IF NOT EXISTS audit_key_history (
  audit_key_version INTEGER PRIMARY KEY CHECK (audit_key_version >= 1),
  mode TEXT NOT NULL CHECK (mode IN ('single', 'any_of_n', 'all_of_n')),
  auditors_json TEXT NOT NULL,
  activated_at_ms INTEGER NOT NULL,
  retired_at_ms INTEGER
) STRICT;

-- -----------------------------------------------------------------------------
-- 2. Principals, Enrolled Devices & Ephemeral Guest Leases
-- -----------------------------------------------------------------------------

-- Table 4/22: Registered user accounts (u_<uuidv7>) storing Argon2id password
-- hashes, encrypted TOTP seeds (totp_secret_enc) + replay watermark
-- (totp_last_step) + hashed single-use recovery codes, public profile metadata,
-- active GPG binding cache, and DM privacy policy.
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

-- Table 5/22: Enrolled per-user devices (d_<uuidv7>) holding Ed25519 signing
-- and X25519 key-agreement public keys, soft-revocation timestamp (kept for
-- historical signature verification), and optional KEY-2 cross-device
-- endorsement signature from an existing trusted device of the same user.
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

-- Table 6/22: Time-bounded ephemeral guest leases (g_<uuidv7>) permitted on
-- Track A only when enabled by server_policies.guest_enabled.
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

-- -----------------------------------------------------------------------------
-- 3. Track A Chats, RBAC Membership, Messages & Recall Retention
-- -----------------------------------------------------------------------------

-- Table 7/22: Track A chat rooms (c_<uuidv7>) across direct, group,
-- public_channel, and private_room types, including active epoch counter,
-- signed encrypted announcement, L2 policy overrides (bounded by L1), soft
-- archive state, and client-side rekey flag (needs_epoch_rotation).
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

-- Table 8/22: Per-chat membership, RBAC role/permission_mask, opaque client-
-- sealed epoch key bundle (wrapped_epoch_key_for_devices), read cursor, and
-- mute timestamps. CHECK strictly forbids granting privileged roles to guests.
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

-- Table 9/22: Track A encrypted message log ordered by UNIQUE(chat_id, chat_seq).
-- Stores DualKeyEnvelope blobs, sender Ed25519 signature, and Merkle leaf hash.
-- On recall, is_recalled becomes 1 and live payload columns are nulled while
-- the original envelope is preserved in messages_retained.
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

-- Table 10/22: Per-(chat, user, UTC day) counter enforcing @all daily quota
-- limits configured at L1 (server_policies) or L2 (chats).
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

-- Table 11/22: Signed recall tombstones (r_<uuidv7>) recording who recalled a
-- message and anchoring the recall into the chat's Merkle audit chain.
-- At most one recall event exists per target_message_id.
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

-- Table 12/22: Forensic retention vault holding the original DualKeyEnvelope
-- of recalled Track A messages for offline auditor inspection until retention
-- expiry. ON DELETE RESTRICT prevents deleting a referenced recall_event.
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

-- Table 13/22: Per-chat pinned message flags toggled by authorized moderators.
CREATE TABLE IF NOT EXISTS pinned_messages (
  chat_id TEXT NOT NULL REFERENCES chats(chat_id) ON DELETE CASCADE,
  message_id TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  pinned_by TEXT NOT NULL CHECK (pinned_by LIKE 'u_%'),
  pinned_flag INTEGER NOT NULL DEFAULT 1 CHECK (pinned_flag IN (0, 1)),
  pinned_at_ms INTEGER NOT NULL,
  PRIMARY KEY (chat_id, message_id)
) STRICT;

-- -----------------------------------------------------------------------------
-- 4. Merkle Audit Checkpoints, CAS Media & Hash-Chained Audit Logs
-- -----------------------------------------------------------------------------

-- Table 14/22: Server-signed Merkle checkpoints (k_<uuidv7>) sealing contiguous
-- [range_start_seq, range_end_seq] message slices and chaining prev_checkpoint_hash.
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

-- Table 15/22: Track A Content-Addressed Storage (CAS) object catalog keyed by
-- 64-hex SHA-256 digest of the encrypted blob (or avatar). gc_eligible_after_ms
-- coordinates grace-period garbage collection once all references are purgeable.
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

-- Table 16/22: Join table linking Track A messages to CAS media_blobs and
-- tracking visibility lifecycle (ACTIVE -> RECALLED_RETAINED -> PURGEABLE).
-- ON DELETE RESTRICT prevents GC from unlinking a blob still referenced here.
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

-- Table 17/22: Append-only SHA-256 hash-chained operational audit log
-- (a_<uuidv7>) recording security-relevant Track A / admin / CLI actions.
-- Never logs Track B message content or private keys.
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

-- -----------------------------------------------------------------------------
-- 5. Invites, Reactions, User Blocks, Hosted GPG Keys & Checkpoint Rotations
-- -----------------------------------------------------------------------------

-- Table 18/22: Admin-issued self-registration invite tokens (i_<uuidv7>).
-- Only SHA-256 hashes of plaintext tokens are stored (never raw tokens).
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

-- Table 19/22: Per-message emoji reactions keyed by (chat, message, principal, emoji).
CREATE TABLE IF NOT EXISTS message_reactions (
  chat_id TEXT NOT NULL REFERENCES chats(chat_id) ON DELETE CASCADE,
  message_id TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
  principal_id TEXT NOT NULL CHECK (principal_id LIKE 'u_%' OR principal_id LIKE 'g_%'),
  emoji TEXT NOT NULL CHECK (length(emoji) > 0 AND length(emoji) <= 32),
  created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (chat_id, message_id, principal_id, emoji)
) STRICT;
CREATE INDEX IF NOT EXISTS idx_message_reactions_msg ON message_reactions(chat_id, message_id);

-- Table 20/22: Directional user block list (self-blocking forbidden by CHECK).
CREATE TABLE IF NOT EXISTS user_blocks (
  blocker_user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  blocked_user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  created_at_ms INTEGER NOT NULL,
  PRIMARY KEY (blocker_user_id, blocked_user_id),
  CHECK (blocker_user_id <> blocked_user_id)
) STRICT;

-- Table 21/22: Full hosted OpenPGP/GPG key lifecycle history per user
-- (active / retired / revoked) plus optional GPG-4 handover signatures linking
-- rotated keys for continuous historical message authorship verification.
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

-- Table 22/22: Signed KEY-4 checkpoint signing key rotation certificates
-- (version >= 2) allowing clients to verify Ed25519 checkpoint key handoffs.
CREATE TABLE IF NOT EXISTS checkpoint_key_rotations (
  key_version INTEGER PRIMARY KEY CHECK (key_version >= 2),
  old_ed25519_pub BLOB NOT NULL,
  new_ed25519_pub BLOB NOT NULL,
  valid_from_ms INTEGER NOT NULL,
  signed_by_old_key BLOB NOT NULL,
  created_at_ms INTEGER NOT NULL
) STRICT;

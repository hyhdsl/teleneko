-- =============================================================================
-- teleneko Track A Initial Schema (MySQL 8.0+ InnoDB Dialect — 22 Tables)
-- =============================================================================
-- Architectural & Security Invariants:
-- 1. Track B Zero-Table Isolation: Track B volatile 1-to-1 Double-Ratchet
--    sessions (s_<uuidv7>) intentionally have ZERO tables, columns, or indexes
--    in this database. All Track B state lives strictly in RAM.
-- 2. Binary Collation & InnoDB ACID: Every table uses ENGINE=InnoDB with
--    utf8mb4_0900_bin for exact case/byte-sensitive identifier, emoji, and
--    checksum comparisons alongside transactional foreign-key enforcement.
-- 3. Dual-Key E2EE & Forensic Retention: Recalled Track A envelopes move into
--    messages_retained (guarded by ON DELETE RESTRICT on recall_events) while
--    CAS objects in media_blobs are guarded by ON DELETE RESTRICT on
--    chat_media_refs until garbage-collection eligibility is satisfied.
-- 4. Tamper-Evident Audit & Key Lifecycle: merkle_checkpoints, audit_logs,
--    user_gpg_keys (GPG-4 handover history), and checkpoint_key_rotations
--    (KEY-4 delegation certs) maintain verifiable cryptographic continuity.
-- 5. Schema Parity: All 22 tables mirror migrations/sqlite/0001_initial_track_a_schema.sql.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. Migration Tracking & Global L1 Tenant Policy
-- -----------------------------------------------------------------------------

-- Table 1/22: Tracks applied SQL migrations and their SHA-256 file checksums
-- to detect drift or tampered migration scripts at server boot.
CREATE TABLE IF NOT EXISTS schema_migrations (
  version VARCHAR(64) PRIMARY KEY,
  checksum_sha256 CHAR(64) NOT NULL,
  applied_at_ms BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 2/22: Singleton L1 tenant policy row (policy_id = 1) governing guest
-- leases, retention bounds, @all quotas, self-recall window, and active Track A
-- offline auditor policy ("single" | "any_of_n" | "all_of_n").
CREATE TABLE IF NOT EXISTS server_policies (
  policy_id TINYINT UNSIGNED PRIMARY KEY CHECK (policy_id = 1),
  guest_enabled TINYINT(1) NOT NULL DEFAULT 0,
  guest_ttl_sec INT UNSIGNED NOT NULL DEFAULT 3600 CHECK (guest_ttl_sec > 0),
  default_retention_days INT UNSIGNED NOT NULL DEFAULT 90 CHECK (default_retention_days > 0),
  max_retention_days INT UNSIGNED NOT NULL DEFAULT 365,
  active_audit_key_version INT UNSIGNED NOT NULL DEFAULT 1,
  active_tak_pub VARBINARY(64) NOT NULL,
  updated_at_ms BIGINT NOT NULL,
  mention_all_daily_limit INT UNSIGNED NOT NULL DEFAULT 3,
  self_recall_window_sec INT UNSIGNED NOT NULL DEFAULT 120,
  audit_policy_mode VARCHAR(16) NOT NULL DEFAULT 'single',
  audit_auditors_json TEXT NOT NULL,
  audit_retention_days INT UNSIGNED NOT NULL DEFAULT 0,
  CHECK (max_retention_days >= default_retention_days),
  CHECK (audit_policy_mode IN ('single', 'any_of_n', 'all_of_n'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 3/22: Immutable versioned history of Track A audit key configurations
-- so offline auditors can resolve historical audit_key_version values.
CREATE TABLE IF NOT EXISTS audit_key_history (
  audit_key_version INT UNSIGNED PRIMARY KEY CHECK (audit_key_version >= 1),
  mode VARCHAR(16) NOT NULL,
  auditors_json TEXT NOT NULL,
  activated_at_ms BIGINT NOT NULL,
  retired_at_ms BIGINT NULL,
  CHECK (mode IN ('single', 'any_of_n', 'all_of_n'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- -----------------------------------------------------------------------------
-- 2. Principals, Enrolled Devices & Ephemeral Guest Leases
-- -----------------------------------------------------------------------------

-- Table 4/22: Registered user accounts (u_<uuidv7>) storing Argon2id password
-- hashes, encrypted TOTP seeds (totp_secret_enc) + replay watermark
-- (totp_last_step) + hashed single-use recovery codes, public profile metadata,
-- active GPG binding cache, and DM privacy policy.
CREATE TABLE IF NOT EXISTS users (
  user_id VARCHAR(40) PRIMARY KEY CHECK (user_id LIKE 'u_%'),
  username VARCHAR(128) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  identity_ed25519_pub VARBINARY(32) NOT NULL,
  totp_secret_enc VARBINARY(128) NULL,
  totp_enabled TINYINT(1) NOT NULL DEFAULT 0,
  totp_last_step BIGINT NOT NULL DEFAULT 0,
  recovery_codes_hash_json JSON NOT NULL,
  status ENUM('active', 'disabled', 'locked') NOT NULL DEFAULT 'active',
  created_at_ms BIGINT NOT NULL,
  display_name VARCHAR(128) NOT NULL DEFAULT '',
  avatar_sha256 VARCHAR(64) NOT NULL DEFAULT '',
  bio VARCHAR(512) NOT NULL DEFAULT '',
  gpg_key_fingerprint VARCHAR(64) NOT NULL DEFAULT '',
  gpg_public_key_armored MEDIUMTEXT NULL,
  dm_policy ENUM('everyone', 'shared_chat_only', 'nobody') NOT NULL DEFAULT 'everyone',
  INDEX idx_users_avatar (avatar_sha256)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 5/22: Enrolled per-user devices (d_<uuidv7>) holding Ed25519 signing
-- and X25519 key-agreement public keys, soft-revocation timestamp (kept for
-- historical signature verification), and optional KEY-2 cross-device
-- endorsement signature from an existing trusted device of the same user.
CREATE TABLE IF NOT EXISTS devices (
  device_id VARCHAR(40) PRIMARY KEY CHECK (device_id LIKE 'd_%'),
  user_id VARCHAR(40) NOT NULL,
  device_name VARCHAR(128) NOT NULL,
  sign_ed25519_pub VARBINARY(32) NOT NULL,
  dh_x25519_pub VARBINARY(32) NOT NULL,
  revoked_at_ms BIGINT NULL,
  last_seen_ms BIGINT NOT NULL,
  created_at_ms BIGINT NOT NULL,
  endorsed_by_device_id VARCHAR(40) NOT NULL DEFAULT '',
  endorsement_sig VARBINARY(64) NULL,
  endorsed_at_ms BIGINT NOT NULL DEFAULT 0,
  CONSTRAINT fk_devices_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE,
  INDEX idx_devices_user_active (user_id, revoked_at_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 6/22: Time-bounded ephemeral guest leases (g_<uuidv7>) permitted on
-- Track A only when enabled by server_policies.guest_enabled.
CREATE TABLE IF NOT EXISTS guest_leases (
  guest_id VARCHAR(40) PRIMARY KEY CHECK (guest_id LIKE 'g_%'),
  display_name VARCHAR(128) NOT NULL,
  ephemeral_ed25519_pub VARBINARY(32) NOT NULL,
  ephemeral_x25519_pub VARBINARY(32) NULL,
  issued_at_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  revoked_at_ms BIGINT NULL,
  INDEX idx_guest_leases_expires (expires_at_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- -----------------------------------------------------------------------------
-- 3. Track A Chats, RBAC Membership, Messages & Recall Retention
-- -----------------------------------------------------------------------------

-- Table 7/22: Track A chat rooms (c_<uuidv7>) across direct, group,
-- public_channel, and private_room types, including active epoch counter,
-- signed encrypted announcement, L2 policy overrides (bounded by L1), soft
-- archive state, and client-side rekey flag (needs_epoch_rotation).
CREATE TABLE IF NOT EXISTS chats (
  chat_id VARCHAR(40) PRIMARY KEY CHECK (chat_id LIKE 'c_%'),
  chat_type ENUM('direct', 'group', 'public_channel', 'private_room') NOT NULL,
  title VARCHAR(255) NOT NULL,
  current_epoch BIGINT UNSIGNED NOT NULL DEFAULT 1,
  retention_days_override INT UNSIGNED NULL CHECK (retention_days_override IS NULL OR retention_days_override > 0),
  announcement_id VARCHAR(40) NULL,
  announcement_blob MEDIUMBLOB NULL,
  announcement_sig VARBINARY(64) NULL,
  created_at_ms BIGINT NOT NULL,
  slow_mode_max_msgs_per_min INT UNSIGNED NOT NULL DEFAULT 0,
  mention_all_daily_limit_override INT UNSIGNED NULL,
  allow_guests_override TINYINT(1) NULL,
  allow_media_upload TINYINT(1) NOT NULL DEFAULT 1,
  allow_member_invite TINYINT(1) NOT NULL DEFAULT 0,
  extra_policy_json TEXT NOT NULL,
  status ENUM('active', 'archived') NOT NULL DEFAULT 'active',
  archived_at_ms BIGINT NULL,
  needs_epoch_rotation TINYINT(1) NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 8/22: Per-chat membership, RBAC role/permission_mask, opaque client-
-- sealed epoch key bundle (wrapped_epoch_key_for_devices), read cursor, and
-- mute timestamps. CHECK strictly forbids granting privileged roles to guests.
CREATE TABLE IF NOT EXISTS chat_members (
  chat_id VARCHAR(40) NOT NULL,
  principal_id VARCHAR(40) NOT NULL CHECK (principal_id LIKE 'u_%' OR principal_id LIKE 'g_%'),
  role ENUM('owner', 'admin', 'moderator', 'member', 'guest') NOT NULL,
  permission_mask BIGINT UNSIGNED NOT NULL DEFAULT 0,
  joined_epoch BIGINT UNSIGNED NOT NULL DEFAULT 1,
  join_state ENUM('pending', 'active', 'kicked', 'left') NOT NULL DEFAULT 'active',
  wrapped_epoch_key_for_devices MEDIUMBLOB NULL,
  last_read_seq BIGINT UNSIGNED NOT NULL DEFAULT 0,
  updated_at_ms BIGINT NOT NULL,
  muted_until_ms BIGINT NOT NULL DEFAULT 0,
  notifications_muted_until_ms BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (chat_id, principal_id),
  CONSTRAINT fk_chat_members_chat FOREIGN KEY (chat_id) REFERENCES chats(chat_id) ON DELETE CASCADE,
  CHECK (NOT (principal_id LIKE 'g_%' AND role IN ('owner', 'admin', 'moderator'))),
  INDEX idx_chat_members_principal (principal_id, join_state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 9/22: Track A encrypted message log ordered by UNIQUE(chat_id, chat_seq).
-- Stores DualKeyEnvelope blobs, sender Ed25519 signature, and Merkle leaf hash.
-- On recall, is_recalled becomes 1 and live payload columns are nulled while
-- the original envelope is preserved in messages_retained.
CREATE TABLE IF NOT EXISTS messages (
  message_id VARCHAR(40) PRIMARY KEY CHECK (message_id LIKE 'm_%'),
  chat_id VARCHAR(40) NOT NULL,
  chat_seq BIGINT UNSIGNED NOT NULL,
  sender_id VARCHAR(40) NOT NULL CHECK (sender_id LIKE 'u_%' OR sender_id LIKE 'g_%'),
  sender_device_id VARCHAR(40) NULL,
  epoch BIGINT UNSIGNED NOT NULL,
  created_at_ms BIGINT NOT NULL,
  is_recalled TINYINT(1) NOT NULL DEFAULT 0,
  ciphertext MEDIUMBLOB NULL,
  content_nonce VARBINARY(24) NULL,
  wrapped_dek_group VARBINARY(128) NULL,
  group_wrap_nonce VARBINARY(24) NULL,
  wrapped_dek_audit VARBINARY(4096) NULL,
  audit_key_version INT UNSIGNED NOT NULL,
  sig_sender VARBINARY(64) NOT NULL,
  merkle_leaf_hash VARBINARY(32) NOT NULL,
  reply_to_message_id VARCHAR(40) NULL,
  mentioned_principal_ids_json VARCHAR(4096) NOT NULL DEFAULT '[]',
  mention_all TINYINT(1) NOT NULL DEFAULT 0,
  UNIQUE KEY uq_messages_chat_seq (chat_id, chat_seq),
  INDEX idx_messages_chat_created (chat_id, created_at_ms),
  INDEX idx_messages_chat_sender_created (chat_id, sender_id, created_at_ms),
  INDEX idx_messages_reply_target (reply_to_message_id),
  CONSTRAINT fk_messages_chat FOREIGN KEY (chat_id) REFERENCES chats(chat_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 10/22: Per-(chat, user, UTC day) counter enforcing @all daily quota
-- limits configured at L1 (server_policies) or L2 (chats).
CREATE TABLE IF NOT EXISTS mention_all_daily_usage (
  chat_id VARCHAR(40) NOT NULL,
  sender_id VARCHAR(40) NOT NULL CHECK (sender_id LIKE 'u_%'),
  utc_day_index BIGINT NOT NULL,
  used_count INT UNSIGNED NOT NULL DEFAULT 0,
  updated_at_ms BIGINT NOT NULL,
  PRIMARY KEY (chat_id, sender_id, utc_day_index),
  CONSTRAINT fk_mention_all_chat FOREIGN KEY (chat_id) REFERENCES chats(chat_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 11/22: Signed recall tombstones (r_<uuidv7>) recording who recalled a
-- message and anchoring the recall into the chat's Merkle audit chain.
-- At most one recall event exists per target_message_id.
CREATE TABLE IF NOT EXISTS recall_events (
  recall_event_id VARCHAR(40) PRIMARY KEY CHECK (recall_event_id LIKE 'r_%'),
  chat_id VARCHAR(40) NOT NULL,
  target_message_id VARCHAR(40) NOT NULL,
  actor_id VARCHAR(40) NOT NULL CHECK (actor_id LIKE 'u_%'),
  actor_role ENUM('owner', 'admin', 'moderator', 'member') NOT NULL,
  reason_code INT UNSIGNED NOT NULL DEFAULT 0,
  recalled_at_ms BIGINT NOT NULL,
  tombstone_sig VARBINARY(64) NOT NULL,
  tombstone_leaf_hash VARBINARY(32) NOT NULL,
  UNIQUE KEY uq_recall_target (target_message_id),
  CONSTRAINT fk_recall_chat FOREIGN KEY (chat_id) REFERENCES chats(chat_id) ON DELETE CASCADE,
  CONSTRAINT fk_recall_msg FOREIGN KEY (target_message_id) REFERENCES messages(message_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 12/22: Forensic retention vault holding the original DualKeyEnvelope
-- of recalled Track A messages for offline auditor inspection until retention
-- expiry. ON DELETE RESTRICT prevents deleting a referenced recall_event.
CREATE TABLE IF NOT EXISTS messages_retained (
  message_id VARCHAR(40) PRIMARY KEY CHECK (message_id LIKE 'm_%'),
  chat_id VARCHAR(40) NOT NULL,
  recall_event_id VARCHAR(40) NOT NULL,
  sender_id VARCHAR(40) NOT NULL,
  epoch BIGINT UNSIGNED NOT NULL,
  original_created_at_ms BIGINT NOT NULL,
  ciphertext MEDIUMBLOB NOT NULL,
  content_nonce VARBINARY(24) NOT NULL,
  wrapped_dek_group VARBINARY(128) NOT NULL,
  group_wrap_nonce VARBINARY(24) NOT NULL,
  wrapped_dek_audit VARBINARY(4096) NOT NULL,
  audit_key_version INT UNSIGNED NOT NULL,
  sig_sender VARBINARY(64) NOT NULL,
  merkle_leaf_hash VARBINARY(32) NOT NULL,
  retained_at_ms BIGINT NOT NULL,
  INDEX idx_messages_retained_chat_time (chat_id, retained_at_ms),
  CONSTRAINT fk_retained_chat FOREIGN KEY (chat_id) REFERENCES chats(chat_id) ON DELETE CASCADE,
  CONSTRAINT fk_retained_recall FOREIGN KEY (recall_event_id) REFERENCES recall_events(recall_event_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 13/22: Per-chat pinned message flags toggled by authorized moderators.
CREATE TABLE IF NOT EXISTS pinned_messages (
  chat_id VARCHAR(40) NOT NULL,
  message_id VARCHAR(40) NOT NULL,
  pinned_by VARCHAR(40) NOT NULL CHECK (pinned_by LIKE 'u_%'),
  pinned_flag TINYINT(1) NOT NULL DEFAULT 1,
  pinned_at_ms BIGINT NOT NULL,
  PRIMARY KEY (chat_id, message_id),
  CONSTRAINT fk_pinned_chat FOREIGN KEY (chat_id) REFERENCES chats(chat_id) ON DELETE CASCADE,
  CONSTRAINT fk_pinned_msg FOREIGN KEY (message_id) REFERENCES messages(message_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- -----------------------------------------------------------------------------
-- 4. Merkle Audit Checkpoints, CAS Media & Hash-Chained Audit Logs
-- -----------------------------------------------------------------------------

-- Table 14/22: Server-signed Merkle checkpoints (k_<uuidv7>) sealing contiguous
-- [range_start_seq, range_end_seq] message slices and chaining prev_checkpoint_hash.
CREATE TABLE IF NOT EXISTS merkle_checkpoints (
  checkpoint_id VARCHAR(40) PRIMARY KEY CHECK (checkpoint_id LIKE 'k_%'),
  chat_id VARCHAR(40) NOT NULL,
  checkpoint_seq BIGINT UNSIGNED NOT NULL,
  epoch BIGINT UNSIGNED NOT NULL,
  range_start_seq BIGINT UNSIGNED NOT NULL,
  range_end_seq BIGINT UNSIGNED NOT NULL,
  prev_checkpoint_hash VARBINARY(32) NOT NULL,
  merkle_root VARBINARY(32) NOT NULL,
  server_sig VARBINARY(64) NOT NULL,
  created_at_ms BIGINT NOT NULL,
  UNIQUE KEY uq_ckpt_chat_seq (chat_id, checkpoint_seq),
  CONSTRAINT fk_ckpt_chat FOREIGN KEY (chat_id) REFERENCES chats(chat_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 15/22: Track A Content-Addressed Storage (CAS) object catalog keyed by
-- 64-hex SHA-256 digest of the encrypted blob (or avatar). gc_eligible_after_ms
-- coordinates grace-period garbage collection once all references are purgeable.
CREATE TABLE IF NOT EXISTS media_blobs (
  sha256_hex CHAR(64) PRIMARY KEY,
  size_bytes BIGINT UNSIGNED NOT NULL,
  storage_rel_path VARCHAR(128) NOT NULL UNIQUE,
  mime_hint VARCHAR(128) NOT NULL DEFAULT 'application/octet-stream',
  created_at_ms BIGINT NOT NULL,
  gc_eligible_after_ms BIGINT NULL,
  uploader_user_id VARCHAR(40) NOT NULL DEFAULT '',
  INDEX idx_media_blobs_uploader (uploader_user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 16/22: Join table linking Track A messages to CAS media_blobs and
-- tracking visibility lifecycle (ACTIVE -> RECALLED_RETAINED -> PURGEABLE).
-- ON DELETE RESTRICT prevents GC from unlinking a blob still referenced here.
CREATE TABLE IF NOT EXISTS chat_media_refs (
  ref_id BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT,
  chat_id VARCHAR(40) NOT NULL,
  message_id VARCHAR(40) NOT NULL,
  sha256_hex CHAR(64) NOT NULL,
  epoch BIGINT UNSIGNED NOT NULL,
  visibility_state ENUM('ACTIVE', 'RECALLED_RETAINED', 'PURGEABLE') NOT NULL DEFAULT 'ACTIVE',
  created_at_ms BIGINT NOT NULL,
  INDEX idx_chat_media_refs_lookup (chat_id, sha256_hex, visibility_state),
  INDEX idx_chat_media_refs_blob (sha256_hex, visibility_state),
  CONSTRAINT fk_media_ref_chat FOREIGN KEY (chat_id) REFERENCES chats(chat_id) ON DELETE CASCADE,
  CONSTRAINT fk_media_ref_msg FOREIGN KEY (message_id) REFERENCES messages(message_id) ON DELETE CASCADE,
  CONSTRAINT fk_media_ref_blob FOREIGN KEY (sha256_hex) REFERENCES media_blobs(sha256_hex) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 17/22: Append-only SHA-256 hash-chained operational audit log
-- (a_<uuidv7>) recording security-relevant Track A / admin / CLI actions.
-- Never logs Track B message content or private keys.
CREATE TABLE IF NOT EXISTS audit_logs (
  audit_id VARCHAR(40) PRIMARY KEY CHECK (audit_id LIKE 'a_%'),
  actor_id VARCHAR(40) NOT NULL,
  actor_kind ENUM('user', 'admin', 'bot', 'mcp', 'cli', 'system') NOT NULL,
  action_type VARCHAR(64) NOT NULL,
  target_chat_id VARCHAR(40) NULL CHECK (target_chat_id IS NULL OR target_chat_id LIKE 'c_%'),
  target_entity_id VARCHAR(40) NULL,
  metadata_json JSON NOT NULL,
  prev_log_hash VARBINARY(32) NOT NULL,
  entry_hash VARBINARY(32) NOT NULL,
  created_at_ms BIGINT NOT NULL,
  INDEX idx_audit_logs_created (created_at_ms),
  INDEX idx_audit_logs_chat_created (target_chat_id, created_at_ms),
  INDEX idx_audit_logs_actor_created (actor_id, created_at_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- -----------------------------------------------------------------------------
-- 5. Invites, Reactions, User Blocks, Hosted GPG Keys & Checkpoint Rotations
-- -----------------------------------------------------------------------------

-- Table 18/22: Admin-issued self-registration invite tokens (i_<uuidv7>).
-- Only SHA-256 hashes of plaintext tokens are stored (never raw tokens).
CREATE TABLE IF NOT EXISTS invite_tokens (
  invite_id VARCHAR(40) PRIMARY KEY CHECK (invite_id LIKE 'i_%'),
  token_hash_sha256 CHAR(64) NOT NULL UNIQUE,
  created_by VARCHAR(64) NOT NULL,
  max_uses INT UNSIGNED NOT NULL DEFAULT 1,
  used_count INT UNSIGNED NOT NULL DEFAULT 0,
  expires_at_ms BIGINT NOT NULL,
  revoked_at_ms BIGINT NULL,
  note VARCHAR(255) NOT NULL DEFAULT '',
  created_at_ms BIGINT NOT NULL,
  INDEX idx_invite_tokens_expires (expires_at_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 19/22: Per-message emoji reactions keyed by (chat, message, principal, emoji).
CREATE TABLE IF NOT EXISTS message_reactions (
  chat_id VARCHAR(40) NOT NULL,
  message_id VARCHAR(40) NOT NULL,
  principal_id VARCHAR(40) NOT NULL CHECK (principal_id LIKE 'u_%' OR principal_id LIKE 'g_%'),
  emoji VARCHAR(32) NOT NULL,
  created_at_ms BIGINT NOT NULL,
  PRIMARY KEY (chat_id, message_id, principal_id, emoji),
  INDEX idx_message_reactions_msg (chat_id, message_id),
  CONSTRAINT fk_reactions_chat FOREIGN KEY (chat_id) REFERENCES chats(chat_id) ON DELETE CASCADE,
  CONSTRAINT fk_reactions_msg FOREIGN KEY (message_id) REFERENCES messages(message_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 20/22: Directional user block list (self-blocking forbidden by CHECK).
CREATE TABLE IF NOT EXISTS user_blocks (
  blocker_user_id VARCHAR(40) NOT NULL,
  blocked_user_id VARCHAR(40) NOT NULL,
  created_at_ms BIGINT NOT NULL,
  PRIMARY KEY (blocker_user_id, blocked_user_id),
  CHECK (blocker_user_id <> blocked_user_id),
  CONSTRAINT fk_blocks_blocker FOREIGN KEY (blocker_user_id) REFERENCES users(user_id) ON DELETE CASCADE,
  CONSTRAINT fk_blocks_blocked FOREIGN KEY (blocked_user_id) REFERENCES users(user_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 21/22: Full hosted OpenPGP/GPG key lifecycle history per user
-- (active / retired / revoked) plus optional GPG-4 handover signatures linking
-- rotated keys for continuous historical message authorship verification.
CREATE TABLE IF NOT EXISTS user_gpg_keys (
  user_id VARCHAR(40) NOT NULL,
  fingerprint VARCHAR(64) NOT NULL,
  public_key_armored MEDIUMTEXT NOT NULL,
  status ENUM('active', 'retired', 'revoked') NOT NULL DEFAULT 'active',
  created_at_ms BIGINT NOT NULL,
  retired_at_ms BIGINT NULL,
  revoked_at_ms BIGINT NULL,
  handover_from_fingerprint VARCHAR(64) NOT NULL DEFAULT '',
  handover_sig_armored MEDIUMTEXT NULL,
  PRIMARY KEY (user_id, fingerprint),
  INDEX idx_user_gpg_keys_user_status (user_id, status),
  CONSTRAINT fk_user_gpg_keys_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Table 22/22: Signed KEY-4 checkpoint signing key rotation certificates
-- (version >= 2) allowing clients to verify Ed25519 checkpoint key handoffs.
CREATE TABLE IF NOT EXISTS checkpoint_key_rotations (
  key_version INT UNSIGNED PRIMARY KEY CHECK (key_version >= 2),
  old_ed25519_pub VARBINARY(32) NOT NULL,
  new_ed25519_pub VARBINARY(32) NOT NULL,
  valid_from_ms BIGINT NOT NULL,
  signed_by_old_key VARBINARY(64) NOT NULL,
  created_at_ms BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

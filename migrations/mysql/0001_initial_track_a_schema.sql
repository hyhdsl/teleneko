-- teleneko Track A initial schema (MySQL 8.0+ InnoDB dialect)
-- Track B (s_<uuidv7>) intentionally has ZERO tables in this database.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version VARCHAR(64) PRIMARY KEY,
  checksum_sha256 CHAR(64) NOT NULL,
  applied_at_ms BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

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

CREATE TABLE IF NOT EXISTS audit_key_history (
  audit_key_version INT UNSIGNED PRIMARY KEY CHECK (audit_key_version >= 1),
  mode VARCHAR(16) NOT NULL,
  auditors_json TEXT NOT NULL,
  activated_at_ms BIGINT NOT NULL,
  retired_at_ms BIGINT NULL,
  CHECK (mode IN ('single', 'any_of_n', 'all_of_n'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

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

CREATE TABLE IF NOT EXISTS mention_all_daily_usage (
  chat_id VARCHAR(40) NOT NULL,
  sender_id VARCHAR(40) NOT NULL CHECK (sender_id LIKE 'u_%'),
  utc_day_index BIGINT NOT NULL,
  used_count INT UNSIGNED NOT NULL DEFAULT 0,
  updated_at_ms BIGINT NOT NULL,
  PRIMARY KEY (chat_id, sender_id, utc_day_index),
  CONSTRAINT fk_mention_all_chat FOREIGN KEY (chat_id) REFERENCES chats(chat_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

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

CREATE TABLE IF NOT EXISTS user_blocks (
  blocker_user_id VARCHAR(40) NOT NULL,
  blocked_user_id VARCHAR(40) NOT NULL,
  created_at_ms BIGINT NOT NULL,
  PRIMARY KEY (blocker_user_id, blocked_user_id),
  CHECK (blocker_user_id <> blocked_user_id),
  CONSTRAINT fk_blocks_blocker FOREIGN KEY (blocker_user_id) REFERENCES users(user_id) ON DELETE CASCADE,
  CONSTRAINT fk_blocks_blocked FOREIGN KEY (blocked_user_id) REFERENCES users(user_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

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

CREATE TABLE IF NOT EXISTS checkpoint_key_rotations (
  key_version INT UNSIGNED PRIMARY KEY CHECK (key_version >= 2),
  old_ed25519_pub VARBINARY(32) NOT NULL,
  new_ed25519_pub VARBINARY(32) NOT NULL,
  valid_from_ms BIGINT NOT NULL,
  signed_by_old_key VARBINARY(64) NOT NULL,
  created_at_ms BIGINT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- Teleneko Server — Production MySQL 8.0 Least-Privilege Online App Role (DB-3)
--
-- Security invariant:
--   The online application database user MUST NOT hold UPDATE or DELETE privileges
--   on append-only tamper-evident audit/integrity tables (`audit_logs`,
--   `merkle_checkpoints`, `recall_events`, `checkpoint_key_rotations`,
--   `audit_key_history`), nor DDL privileges (`DROP`, `ALTER`, `CREATE`).
--   Even if the online server process is compromised, an attacker using the online
--   DB credentials cannot alter or erase historical audit entries or checkpoints.
--
-- Usage:
--   1. Run schema migrations as a separate privileged migration account.
--   2. Replace `'teleneko_app'@'%'`, `<STRONG_PASSWORD>`, and `teleneko` below.
--   3. Apply as DBA / root:
--        mysql -u root -p < deploy/sql/mysql_least_privilege_app_role.sql

CREATE USER IF NOT EXISTS 'teleneko_app'@'%' IDENTIFIED BY 'CHANGE_ME_STRONG_PASSWORD';

REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'teleneko_app'@'%';

-- 1. Append-only integrity & audit tables: strictly SELECT and INSERT only (NO UPDATE, NO DELETE).
GRANT SELECT, INSERT ON teleneko.audit_logs TO 'teleneko_app'@'%';
GRANT SELECT, INSERT ON teleneko.merkle_checkpoints TO 'teleneko_app'@'%';
GRANT SELECT, INSERT ON teleneko.recall_events TO 'teleneko_app'@'%';
GRANT SELECT, INSERT ON teleneko.checkpoint_key_rotations TO 'teleneko_app'@'%';
GRANT SELECT, INSERT ON teleneko.audit_key_history TO 'teleneko_app'@'%';

-- 2. Schema migration ledger: read-only for the online runtime daemon.
GRANT SELECT ON teleneko.schema_migrations TO 'teleneko_app'@'%';

-- 3. Operational Track A tables: standard DML (no DDL).
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.server_policies TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.users TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.devices TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.guest_leases TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.chats TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.chat_members TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.messages TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.mention_all_daily_usage TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.messages_retained TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.pinned_messages TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.media_blobs TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.chat_media_refs TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.invite_tokens TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.message_reactions TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.user_blocks TO 'teleneko_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON teleneko.user_gpg_keys TO 'teleneko_app'@'%';

FLUSH PRIVILEGES;

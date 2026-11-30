-- mcp-connector-kit: the connector activity log. Optional: skip it if you
-- pass `activity: false` to createConnector.
--
--   event 'connect'   — a user signed in on /oauth/authorize for a client
--   event 'tool_call' — every tool call, reads and writes, any outcome, with
--                       the `reason` the model gave (what the user asked)
--
-- No foreign key to users on purpose: the trail must outlive a deleted
-- account, so the user's name is copied into each row.

CREATE TABLE IF NOT EXISTS `mcp_activity_log` (
  `id` bigint unsigned NOT NULL AUTO_INCREMENT,
  `created_at` datetime(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  `event` varchar(32) NOT NULL,
  `user_id` varchar(64) NOT NULL,
  `user_name` varchar(255) DEFAULT NULL,
  `session_id` varchar(64) DEFAULT NULL,
  `client_id` varchar(64) DEFAULT NULL,
  `client_name` varchar(200) DEFAULT NULL,
  `tool` varchar(100) DEFAULT NULL,
  `is_write` tinyint(1) NOT NULL DEFAULT 0,
  `outcome` varchar(16) NOT NULL,
  `arguments` json DEFAULT NULL,
  `reason` varchar(500) DEFAULT NULL,
  `result_excerpt` text DEFAULT NULL,
  `error_message` varchar(1000) DEFAULT NULL,
  `duration_ms` int unsigned DEFAULT NULL,
  `ip` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_mcp_activity_created` (`created_at`),
  KEY `idx_mcp_activity_user` (`user_id`, `id`),
  KEY `idx_mcp_activity_tool` (`tool`, `id`),
  KEY `idx_mcp_activity_write` (`is_write`, `id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- mcp-connector-kit: OAuth 2.1 tables (MySQL 8 / MariaDB 10.6+).
--
-- Claude and ChatGPT register themselves (RFC 7591), send the user through
-- the host's own login page, and receive the host's normal session token as
-- the access token. Only SHA-256 hashes of codes and refresh tokens are stored.
--
-- Copy this file into the host's migrations folder under a name that sorts
-- after its users/sessions tables. user_id and session_id are varchar so any
-- id type fits (int, uuid); add a foreign key to your users table if you want
-- codes and tokens to go with a deleted user.

CREATE TABLE IF NOT EXISTS `oauth_clients` (
  `client_id` varchar(64) NOT NULL,
  `client_name` varchar(200) DEFAULT NULL,
  `redirect_uris` json NOT NULL,
  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`client_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Single use, short lived, bound to the PKCE challenge and the exact redirect_uri.
CREATE TABLE IF NOT EXISTS `oauth_codes` (
  `code_hash` char(64) NOT NULL,
  `client_id` varchar(64) NOT NULL,
  `user_id` varchar(64) NOT NULL,
  `redirect_uri` varchar(2000) NOT NULL,
  `code_challenge` varchar(128) NOT NULL,
  `scope` varchar(200) DEFAULT NULL,
  `expires_at` datetime NOT NULL,
  `used_at` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`code_hash`),
  KEY `idx_oauth_codes_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Rotate on every use: the row is revoked, the host session it backed is
-- deleted, and a new pair is issued. session_id is the host session whose
-- token is the current access token.
CREATE TABLE IF NOT EXISTS `oauth_refresh_tokens` (
  `token_hash` char(64) NOT NULL,
  `client_id` varchar(64) NOT NULL,
  `user_id` varchar(64) NOT NULL,
  `session_id` varchar(64) DEFAULT NULL,
  `scope` varchar(200) DEFAULT NULL,
  `expires_at` datetime NOT NULL,
  `revoked_at` datetime DEFAULT NULL,
  `created_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`token_hash`),
  KEY `idx_oauth_refresh_user` (`user_id`),
  KEY `idx_oauth_refresh_session` (`session_id`),
  KEY `idx_oauth_refresh_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

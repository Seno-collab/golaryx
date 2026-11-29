CREATE TABLE IF NOT EXISTS identity_accounts (
    email VARCHAR(254) PRIMARY KEY,
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
);

CREATE TABLE IF NOT EXISTS identity_sessions (
    session_id VARCHAR(36) PRIMARY KEY,
    email VARCHAR(254) NOT NULL,
    expires_at BIGINT NOT NULL,
    created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT fk_identity_session_account
        FOREIGN KEY (email) REFERENCES identity_accounts (email) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS identity_refresh_tokens (
    token_hash VARCHAR(64) PRIMARY KEY,
    session_id VARCHAR(36) NOT NULL,
    consumed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    CONSTRAINT fk_identity_refresh_session
        FOREIGN KEY (session_id) REFERENCES identity_sessions (session_id) ON DELETE CASCADE
);

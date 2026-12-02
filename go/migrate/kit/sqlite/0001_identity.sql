-- nodekit: kit-owned. Creates tables only; no migration ever inserts a user.
CREATE TABLE users (
	id         TEXT PRIMARY KEY,
	username   TEXT NOT NULL UNIQUE COLLATE NOCASE,
	disabled   INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
	created_at INTEGER NOT NULL
) STRICT;

-- secret_hash is NULL for a directory identity.
CREATE TABLE identities (
	user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	issuer      TEXT NOT NULL,
	subject     TEXT NOT NULL,
	secret_hash TEXT,
	UNIQUE (issuer, subject)
) STRICT;
CREATE INDEX identities_user ON identities (user_id);
CREATE UNIQUE INDEX identities_one_local ON identities (user_id) WHERE issuer = 'local';

CREATE TABLE sessions (
	token_hash TEXT PRIMARY KEY,
	user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	source     TEXT NOT NULL,
	expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expiry ON sessions (expires_at);

CREATE TABLE roles (
	name TEXT PRIMARY KEY
) STRICT;

CREATE TABLE role_permissions (
	role       TEXT NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
	permission TEXT NOT NULL,
	PRIMARY KEY (role, permission)
) STRICT;
CREATE INDEX role_permissions_permission ON role_permissions (permission);

CREATE TABLE assignments (
	user_id TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	role    TEXT NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
	PRIMARY KEY (user_id, role)
) STRICT;

CREATE TABLE grants (
	user_id       TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	resource_type TEXT NOT NULL,
	resource_id   TEXT NOT NULL,
	role          TEXT NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
	PRIMARY KEY (user_id, resource_type, resource_id, role)
) STRICT;

-- scopes is space-separated.
CREATE TABLE access_tokens (
	token_hash TEXT PRIMARY KEY,
	user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	name       TEXT NOT NULL,
	scopes     TEXT NOT NULL,
	expires_at INTEGER NOT NULL,
	UNIQUE (user_id, name)
) STRICT;

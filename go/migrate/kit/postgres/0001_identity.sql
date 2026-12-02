-- nodekit: kit-owned. Creates tables only; no migration ever inserts a user.
-- Text columns compare bytewise ("C", as SQLite's BINARY). A username holds no A to Z, so UNIQUE ignores ASCII case.
CREATE TABLE users (
	id         TEXT COLLATE "C" PRIMARY KEY,
	username   TEXT COLLATE "C" NOT NULL UNIQUE CHECK (username = lower(username)),
	disabled   BOOLEAN NOT NULL DEFAULT FALSE,
	created_at BIGINT NOT NULL
);

-- secret_hash is NULL for a directory identity.
CREATE TABLE identities (
	user_id     TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	issuer      TEXT COLLATE "C" NOT NULL,
	subject     TEXT COLLATE "C" NOT NULL,
	secret_hash TEXT COLLATE "C",
	UNIQUE (issuer, subject)
);
CREATE INDEX identities_user ON identities (user_id);
CREATE UNIQUE INDEX identities_one_local ON identities (user_id) WHERE issuer = 'local';

CREATE TABLE sessions (
	token_hash TEXT COLLATE "C" PRIMARY KEY,
	user_id    TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	source     TEXT COLLATE "C" NOT NULL,
	expires_at BIGINT NOT NULL
);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expiry ON sessions (expires_at);

CREATE TABLE roles (
	name TEXT COLLATE "C" PRIMARY KEY
);

CREATE TABLE role_permissions (
	role       TEXT COLLATE "C" NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
	permission TEXT COLLATE "C" NOT NULL,
	PRIMARY KEY (role, permission)
);
CREATE INDEX role_permissions_permission ON role_permissions (permission);

CREATE TABLE assignments (
	user_id TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	role    TEXT COLLATE "C" NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
	PRIMARY KEY (user_id, role)
);

CREATE TABLE grants (
	user_id       TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	resource_type TEXT COLLATE "C" NOT NULL,
	resource_id   TEXT COLLATE "C" NOT NULL,
	role          TEXT COLLATE "C" NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
	PRIMARY KEY (user_id, resource_type, resource_id, role)
);

-- scopes is space-separated.
CREATE TABLE access_tokens (
	token_hash TEXT COLLATE "C" PRIMARY KEY,
	user_id    TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	name       TEXT COLLATE "C" NOT NULL,
	scopes     TEXT COLLATE "C" NOT NULL,
	expires_at BIGINT NOT NULL,
	UNIQUE (user_id, name)
);

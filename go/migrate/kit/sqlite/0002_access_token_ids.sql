-- nodekit: kit-owned. Gives access tokens an id and a creation time; created_at is NULL for older tokens.
CREATE TABLE access_tokens_next (
	id         TEXT PRIMARY KEY,
	token_hash TEXT NOT NULL UNIQUE,
	user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	name       TEXT NOT NULL,
	scopes     TEXT NOT NULL,
	created_at INTEGER,
	expires_at INTEGER NOT NULL,
	UNIQUE (user_id, name)
) STRICT;
INSERT INTO access_tokens_next (id, token_hash, user_id, name, scopes, expires_at)
	SELECT lower(hex(randomblob(16))), token_hash, user_id, name, scopes, expires_at FROM access_tokens;
DROP TABLE access_tokens;
ALTER TABLE access_tokens_next RENAME TO access_tokens;

-- nodekit: kit-owned. Gives access tokens an id and a creation time; created_at is NULL for older tokens.
CREATE TABLE access_tokens_next (
	id         TEXT COLLATE "C" PRIMARY KEY,
	token_hash TEXT COLLATE "C" NOT NULL UNIQUE,
	user_id    TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	name       TEXT COLLATE "C" NOT NULL,
	scopes     TEXT COLLATE "C" NOT NULL,
	created_at BIGINT,
	expires_at BIGINT NOT NULL,
	UNIQUE (user_id, name)
);
INSERT INTO access_tokens_next (id, token_hash, user_id, name, scopes, expires_at)
	SELECT replace(gen_random_uuid()::text, '-', ''), token_hash, user_id, name, scopes, expires_at FROM access_tokens;
DROP TABLE access_tokens;
ALTER TABLE access_tokens_next RENAME TO access_tokens;

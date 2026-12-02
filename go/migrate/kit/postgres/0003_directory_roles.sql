-- nodekit: kit-owned. The roles a directory user's groups mapped to at their last sign-in through the provider.
CREATE TABLE directory_roles (
	user_id TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	role    TEXT COLLATE "C" NOT NULL REFERENCES roles (name) ON DELETE CASCADE,
	PRIMARY KEY (user_id, role)
);

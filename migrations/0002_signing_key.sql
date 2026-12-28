CREATE TABLE forseti_signing_key (
  id TEXT PRIMARY KEY, epoch INTEGER NOT NULL UNIQUE CHECK (epoch > 0), kid TEXT NOT NULL UNIQUE,
  public_jwk TEXT NOT NULL, sealed_private TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('live','kept','ended')),
  made_at INTEGER NOT NULL, ended_at INTEGER
) STRICT;
CREATE UNIQUE INDEX forseti_signing_key_live ON forseti_signing_key (state) WHERE state = 'live';

CREATE TABLE forseti_epoch (
  epoch INTEGER PRIMARY KEY, reason TEXT NOT NULL CHECK (reason IN ('first','changed','stolen','lost','restored')),
  statement TEXT NOT NULL, at INTEGER NOT NULL, actor TEXT NOT NULL, request TEXT UNIQUE
) STRICT;

CREATE TABLE forseti_state (
  name TEXT PRIMARY KEY, epoch INTEGER NOT NULL, seq INTEGER NOT NULL CHECK (seq >= 0)
) STRICT;

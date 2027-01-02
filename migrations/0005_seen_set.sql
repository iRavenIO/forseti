-- The sets of groups that somebody had at a fetch. No column holds a person. set_hash is the SHA-256 of the sorted ids of the
-- groups, and groups their list in JSON. Times are in milliseconds. count_day counts the fetches on the day of last_seen.
CREATE TABLE forseti_seen_set (kind TEXT NOT NULL, set_hash TEXT NOT NULL, "groups" TEXT NOT NULL, first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL, count_day INTEGER NOT NULL, tenant_id TEXT NOT NULL, PRIMARY KEY (kind, set_hash)) STRICT;
-- overridden says that the owner saved the version although it stopped somebody, and sets_hit in how many sets of groups.
ALTER TABLE forseti_version ADD COLUMN overridden INTEGER NOT NULL DEFAULT 0;
ALTER TABLE forseti_version ADD COLUMN sets_hit INTEGER NOT NULL DEFAULT 0;

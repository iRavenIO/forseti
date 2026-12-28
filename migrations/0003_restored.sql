-- What the owner asked for when an epoch began after a restore, one row for each such epoch, by the key of the request. The
-- largest versions_above is a floor for every document, also for one that the restored database does not know. No statement
-- changes or removes a row.
CREATE TABLE forseti_restored (request TEXT PRIMARY KEY, versions_above INTEGER NOT NULL CHECK (versions_above >= 0),
  epoch_above INTEGER NOT NULL CHECK (epoch_above >= 0), tenant_id TEXT NOT NULL) STRICT;

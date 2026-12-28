-- Times are in milliseconds. forseti_document says which version of a document is live; forseti_version keeps every version
-- with its bytes. No statement removes a row of either. floor is the version that a new one must be above, beside every
-- version that is kept.
CREATE TABLE forseti_document (kind TEXT NOT NULL, scope TEXT NOT NULL, doc_id TEXT NOT NULL, live_version INTEGER NOT NULL,
  floor INTEGER NOT NULL DEFAULT 0, gone INTEGER NOT NULL DEFAULT 0, tenant_id TEXT NOT NULL,
  PRIMARY KEY (kind, scope), UNIQUE (kind, doc_id)) STRICT;
CREATE TABLE forseti_version (kind TEXT NOT NULL, scope TEXT NOT NULL, version INTEGER NOT NULL, doc_id TEXT NOT NULL,
  sha384 TEXT NOT NULL, size INTEGER NOT NULL, bytes BLOB NOT NULL, warnings TEXT NOT NULL, actor TEXT NOT NULL, at INTEGER NOT NULL,
  tenant_id TEXT NOT NULL, PRIMARY KEY (kind, scope, version)) STRICT;

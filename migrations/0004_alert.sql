-- The alerts that are open, so that all copies together tell of each once. about tells two causes of one alert apart. step is
-- what is to be told: 'raise' and 'clear' wait for the queue, 'raised' has been told. A row ends when its clear was told.
-- asked_at is when a copy last took it upon itself to tell, in milliseconds like ends_at, the time at which an alert that
-- ends by itself is over. seen is the state of the documents in which a conflict was found.
CREATE TABLE forseti_alert (key TEXT NOT NULL, about TEXT NOT NULL, data TEXT NOT NULL,
  step TEXT NOT NULL CHECK (step IN ('raise','raised','clear')), asked_at INTEGER NOT NULL DEFAULT 0,
  ends_at INTEGER, seen INTEGER, tenant_id TEXT NOT NULL, PRIMARY KEY (key, about)) STRICT;

PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS accounts(
 id INTEGER PRIMARY KEY, handle TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('admin','teacher','controller','invigilator')),
 course TEXT NOT NULL, credential TEXT NOT NULL, otp BLOB NOT NULL, last_step INTEGER DEFAULT -1,
 active INTEGER DEFAULT 1 CHECK(active IN(0,1)), signing BLOB, verification BLOB,
 created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS invitations(
 token TEXT PRIMARY KEY, handle TEXT UNIQUE, name TEXT, role TEXT, course TEXT,
 expires INTEGER NOT NULL, otp BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
 token TEXT PRIMARY KEY, uid INTEGER REFERENCES accounts, started INTEGER, touched INTEGER
);
CREATE TABLE IF NOT EXISTS misses(
 handle TEXT PRIMARY KEY, attempts INTEGER NOT NULL, since INTEGER NOT NULL, until INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS papers(
 id TEXT PRIMARY KEY, title TEXT NOT NULL, course TEXT NOT NULL, owner INTEGER REFERENCES accounts,
 created INTEGER NOT NULL, size INTEGER, digest TEXT, pages INTEGER, scan TEXT,
 wrapped BLOB NOT NULL, nonce BLOB NOT NULL, sealed BLOB NOT NULL, signature BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS grants(
 paper TEXT PRIMARY KEY REFERENCES papers, controller INTEGER REFERENCES accounts,
 recipient INTEGER REFERENCES accounts, opens INTEGER NOT NULL, closes INTEGER NOT NULL,
 issued INTEGER NOT NULL, proof TEXT NOT NULL, CHECK(opens<closes)
);
CREATE TABLE IF NOT EXISTS events(
 id INTEGER PRIMARY KEY AUTOINCREMENT, created INTEGER, actor TEXT, action TEXT, detail TEXT,
 level TEXT, previous TEXT, mac TEXT
);
CREATE TABLE IF NOT EXISTS reviews(
 event INTEGER PRIMARY KEY REFERENCES events, reviewer INTEGER REFERENCES accounts, created INTEGER
);
CREATE TABLE IF NOT EXISTS results(
 id INTEGER PRIMARY KEY, uid INTEGER REFERENCES accounts, created INTEGER, score INTEGER, total INTEGER
);
CREATE INDEX IF NOT EXISTS papers_owner ON papers(owner, created);
CREATE INDEX IF NOT EXISTS events_alert ON events(level, id);
CREATE INDEX IF NOT EXISTS events_actor ON events(actor, id);

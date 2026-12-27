"""The database, with a fingerprint of every row that the key nodes remember.

Every change goes through `change`, which has two nodes record the new fingerprint first. Someone
who edits the file, deletes a row or restores an old copy cannot make the nodes agree with it.

The fingerprint is a sum of curve points, one per row, so one change costs one addition. Rows are
hashed with a secret key: a node sees that something changed, but cannot test guesses about what.
"""

import asyncio
import hmac
import logging
import sqlite3

import oprf
from cluster import Unavailable

log = logging.getLogger("llunchat.ledger")

# No table holds a Telegram id or a list of users. `sealed` can only be opened with the key
# carried by a button or link, and the bot does not keep that key. A channel's key is worked out
# from its owner's Telegram id when they use it.
SCHEMA = """
PRAGMA secure_delete = ON;
DROP TABLE IF EXISTS routes;  -- buttons from before day keys; nothing can open them now
CREATE TABLE IF NOT EXISTS links (id BLOB PRIMARY KEY, sealed BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS buttons (id BLOB PRIMARY KEY, sealed BLOB NOT NULL, day TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS channels (id BLOB PRIMARY KEY, sealed BLOB NOT NULL);
-- Blocks from before the key nodes, under the old #ids. They move to `blocked` when next needed.
CREATE TABLE IF NOT EXISTS blocks (
    thread TEXT NOT NULL,
    by_owner INTEGER NOT NULL,
    PRIMARY KEY (thread, by_owner)
);
CREATE TABLE IF NOT EXISTS blocked (
    thread TEXT NOT NULL,
    by_owner INTEGER NOT NULL,
    PRIMARY KEY (thread, by_owner)
);
CREATE TABLE IF NOT EXISTS reveals (
    thread TEXT NOT NULL,
    by_owner INTEGER NOT NULL,
    day TEXT NOT NULL,  -- when its "Take it back" button was made; both expire together
    PRIMARY KEY (thread, by_owner, day)
);
CREATE TABLE IF NOT EXISTS pending (leaf BLOB PRIMARY KEY);
CREATE TABLE IF NOT EXISTS chain (
    height INTEGER PRIMARY KEY,
    header BLOB NOT NULL,
    leaves BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS config (value TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS changes (count INTEGER NOT NULL);
INSERT INTO changes SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM changes);
-- Not fingerprinted: signatures and Bitcoin proofs prove themselves.
CREATE TABLE IF NOT EXISTS proofs (height INTEGER PRIMARY KEY, signatures TEXT, ots BLOB);
"""
TABLES = {
    "links": ("id", "sealed"),
    "buttons": ("id", "sealed", "day"),
    "channels": ("id", "sealed"),
    "blocks": ("thread", "by_owner"),
    "blocked": ("thread", "by_owner"),
    "reveals": ("thread", "by_owner", "day"),
    "pending": ("leaf",),
    "chain": ("height", "header", "leaves"),
    "config": ("value",),
}
# A node claiming this many more changes than the others is lying.
ABSURD_LEAD = 1_000_000
EMPTY = oprf.hash_point(b"empty database")


class Tampered(Exception):
    pass


def row_point(secret, table, row):
    return oprf.hash_point(
        hmac.digest(secret, b"row:" + repr((table, tuple(row))).encode(), "sha256")
    )


def fingerprint(db, secret):
    total = EMPTY
    for table, columns in TABLES.items():
        for row in db.execute(f"SELECT {', '.join(columns)} FROM {table}"):
            total = oprf.add(total, row_point(secret, table, row))
    return total


class Ledger:
    def __init__(self, path, cluster, secret):
        self.path, self.cluster, self.secret = path, cluster, secret
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.executescript(SCHEMA)
        self.digest = fingerprint(self.db, secret)
        self.previous = None  # the fingerprint before the last change, when known
        self.lock = asyncio.Lock()
        self.tampered = False

    def close(self):
        self.db.close()

    @property
    def count(self):
        return self.db.execute("SELECT count FROM changes").fetchone()[0]

    async def verify(self, accept=False):
        """Compare the database with what the nodes remember. `accept` adopts it regardless."""
        infos = await self.cluster.all("info")
        if len(infos) < oprf.THRESHOLD:
            raise Unavailable("info")
        records = [info["ledger"] for info in infos.values() if info["ledger"]]
        records.sort(key=lambda record: record["count"], reverse=True)
        while len(records) > 1 and records[0]["count"] - records[1]["count"] > ABSURD_LEAD:
            log.error("Ignoring a key node that claims %d changes", records.pop(0)["count"])
        if accept:
            # Two ahead: a node only takes the very next change if it follows from the last.
            count = max(self.count, records[0]["count"] if records else 0) + 2
            await self.record(count, self.digest, self.digest)
            self.db.execute("UPDATE changes SET count = ?", (count,))
            return
        if not records:
            if self.count:
                raise Tampered("the key nodes have never seen this database")
            return
        mine = self.count, self.digest.hex()
        exact = [r for r in records if (r["count"], r["digest"]) == mine]
        # Recorded, but we stopped or gave up before saving that change.
        unsaved = [r for r in records if (r["count"] - 1, r["previous"]) == mine]
        matching = exact + unsaved
        newest = any(r["count"] == records[0]["count"] for r in matching)
        # Every saved change reached two nodes, so an old copy can match at most one of them.
        if not newest and len(matching) < oprf.THRESHOLD:
            raise Tampered("the database is not the one the key nodes recorded")
        if exact:
            self.previous = bytes.fromhex(exact[0]["previous"])

    async def record(self, count, digest, previous):
        await self.cluster.quorum(
            "record", count=count, digest=digest.hex(), previous=previous.hex()
        )

    def has(self, table, row):
        where = " AND ".join(f"{column} = ?" for column in TABLES[table])
        return self.db.execute(f"SELECT 1 FROM {table} WHERE {where}", row).fetchone() is not None

    async def change(self, add=(), remove=()):
        """Apply [(table, row), ...]. Adding a present row or removing an absent one is a no-op."""
        async with self.lock:
            if self.tampered:
                raise Tampered("the database was changed behind our back")
            add = [(table, row) for table, row in add if not self.has(table, row)]
            remove = [(table, row) for table, row in remove if self.has(table, row)]
            if not add and not remove:
                return
            digest = self.digest
            for table, row in add:
                digest = oprf.add(digest, row_point(self.secret, table, row))
            for table, row in remove:
                digest = oprf.sub(digest, row_point(self.secret, table, row))
            count = self.count + 1
            try:
                await self.record(count, digest, self.digest)
            except Unavailable:
                # A node may hold a change that failed and was never saved. Remind it, then retry.
                if self.previous is None:
                    raise
                await self.cluster.all(
                    "record",
                    count=self.count,
                    digest=self.digest.hex(),
                    previous=self.previous.hex(),
                )
                await self.record(count, digest, self.digest)
            self.db.execute("BEGIN IMMEDIATE")
            try:
                for table, row in remove:
                    where = " AND ".join(f"{column} = ?" for column in TABLES[table])
                    self.db.execute(f"DELETE FROM {table} WHERE {where}", row)
                for table, row in add:
                    marks = ", ".join("?" * len(row))
                    self.db.execute(f"INSERT INTO {table} VALUES ({marks})", row)
                self.db.execute("UPDATE changes SET count = ?", (count,))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.digest, self.previous = digest, self.digest

    async def audit(self):
        """Recount every row, to notice edits made while the bot is running."""

        def recount():
            db = sqlite3.connect(self.path)
            try:
                return fingerprint(db, self.secret)
            finally:
                db.close()

        async with self.lock:
            if await asyncio.to_thread(recount) != self.digest:
                self.tampered = True
                raise Tampered("the database was changed behind our back")

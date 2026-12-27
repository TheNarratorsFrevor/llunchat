"""The database, with a fingerprint of every row that the key nodes remember.

Every change goes through `change`, which has two nodes record the new fingerprint first. Someone
who edits the file, deletes a row or restores an old copy cannot make the nodes agree with it.

The fingerprint is a sum of curve points, one per row, so one change costs one addition.
"""

import asyncio
import hashlib
import sqlite3

import oprf
from cluster import Unavailable

# No table holds a Telegram id or a list of users. `sealed` can only be opened with the key
# carried by a button or link, and the bot does not keep that key.
SCHEMA = """
PRAGMA secure_delete = ON;
DROP TABLE IF EXISTS routes;  -- buttons from before day keys; nothing can open them now
CREATE TABLE IF NOT EXISTS links (id BLOB PRIMARY KEY, sealed BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS buttons (id BLOB PRIMARY KEY, sealed BLOB NOT NULL, day TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS blocks (
    thread TEXT NOT NULL,
    by_owner INTEGER NOT NULL,
    PRIMARY KEY (thread, by_owner)
);
CREATE TABLE IF NOT EXISTS reveals (
    thread TEXT NOT NULL,
    by_owner INTEGER NOT NULL,
    PRIMARY KEY (thread, by_owner)
);
CREATE TABLE IF NOT EXISTS pending (leaf BLOB PRIMARY KEY);
CREATE TABLE IF NOT EXISTS chain (
    height INTEGER PRIMARY KEY,
    header BLOB NOT NULL,
    leaves BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS config (value TEXT PRIMARY KEY);
-- Not fingerprinted: signatures and Bitcoin proofs prove themselves.
CREATE TABLE IF NOT EXISTS proofs (height INTEGER PRIMARY KEY, signatures TEXT, ots BLOB);
"""
TABLES = {
    "links": ("id", "sealed"),
    "buttons": ("id", "sealed", "day"),
    "blocks": ("thread", "by_owner"),
    "reveals": ("thread", "by_owner"),
    "pending": ("leaf",),
    "chain": ("height", "header", "leaves"),
    "config": ("value",),
}
EMPTY = oprf.hash_point(b"empty database")


class Tampered(Exception):
    pass


def row_point(table, row):
    return oprf.hash_point(hashlib.sha256(repr((table, tuple(row))).encode()).digest())


def fingerprint(db):
    total = EMPTY
    for table, columns in TABLES.items():
        for row in db.execute(f"SELECT {', '.join(columns)} FROM {table}"):
            total = oprf.add(total, row_point(table, row))
    return total


class Ledger:
    def __init__(self, path, cluster):
        self.path, self.cluster = path, cluster
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.executescript(SCHEMA)
        self.digest = fingerprint(self.db)
        self.lock = asyncio.Lock()
        self.tampered = False

    def close(self):
        self.db.close()

    @property
    def count(self):
        return self.db.execute("PRAGMA user_version").fetchone()[0]

    async def verify(self, accept=False):
        """Compare the database with what the nodes remember. `accept` adopts it regardless."""
        infos = await self.cluster.all("info")
        if len(infos) < oprf.THRESHOLD:
            raise Unavailable("info")
        records = [info["ledger"] for info in infos.values() if info["ledger"]]
        latest = max(records, key=lambda r: r["count"], default=None)
        mine = (self.count, self.digest.hex())
        if accept:
            count = max(self.count, latest["count"] if latest else 0) + 2
            await self.record(count, self.digest, self.digest)
            self.db.execute(f"PRAGMA user_version = {count}")
        elif latest is None:
            if self.count:
                raise Tampered("the key nodes have never seen this database")
        elif mine not in (
            (latest["count"], latest["digest"]),
            # The last change was recorded, but we stopped before saving it.
            (latest["count"] - 1, latest["previous"]),
        ):
            raise Tampered("the database is not the one the key nodes recorded")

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
                digest = oprf.add(digest, row_point(table, row))
            for table, row in remove:
                digest = oprf.sub(digest, row_point(table, row))
            count = self.count + 1
            await self.record(count, digest, self.digest)
            self.db.execute("BEGIN IMMEDIATE")
            try:
                for table, row in remove:
                    where = " AND ".join(f"{column} = ?" for column in TABLES[table])
                    self.db.execute(f"DELETE FROM {table} WHERE {where}", row)
                for table, row in add:
                    marks = ", ".join("?" * len(row))
                    self.db.execute(f"INSERT INTO {table} VALUES ({marks})", row)
                self.db.execute(f"PRAGMA user_version = {count}")
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            self.digest = digest

    async def audit(self):
        """Recount every row, to notice edits made while the bot is running."""

        def recount():
            db = sqlite3.connect(self.path)
            try:
                return fingerprint(db)
            finally:
                db.close()

        async with self.lock:
            if await asyncio.to_thread(recount) != self.digest:
                self.tampered = True
                raise Tampered("the database was changed behind our back")

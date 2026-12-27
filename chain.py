"""The message chain: salted commitments, Merkle trees, a little mining, and Bitcoin anchors.

Our own proof of work is decoration: anyone could redo it. What makes history hard to rewrite is
the key nodes' signatures and, once confirmed, Bitcoin's proof of work via OpenTimestamps.
"""

import hashlib
import logging
import os
import random
import secrets
import struct
from typing import NamedTuple

from opentimestamps.calendar import RemoteCalendar
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.op import OpSHA256
from opentimestamps.core.serialize import BytesDeserializationContext, BytesSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp

log = logging.getLogger("llunchat.chain")

BLOCK_SECONDS = int(os.environ.get("BLOCK_SECONDS", 600))
BITS = 18  # leading zero bits of a block hash: under a second of work
MIN_LEAVES = 16
ANCHOR_EVERY = 6  # blocks; an anchor also covers every block before it
CALENDARS = [
    "https://alice.btc.calendar.opentimestamps.org",
    "https://bob.btc.calendar.opentimestamps.org",
    "https://finney.calendar.eternitywall.com",
]

HEADER = struct.Struct("!Q32s32sQQ")


class Header(NamedTuple):
    height: int
    prev: bytes
    root: bytes
    time: int
    nonce: int

    def pack(self):
        return HEADER.pack(*self)

    @classmethod
    def unpack(cls, raw):
        try:
            return cls(*HEADER.unpack(raw))
        except struct.error as e:
            raise ValueError("bad header") from e


def commit(salt, media, text):
    """`media` is the SHA-256 of Telegram's id for the attached file, or zeros."""
    return hashlib.sha256(b"\0" + salt + media + text.encode()).digest()


def merkle_root(leaves):
    while len(leaves) > 1:
        leaves = [
            hashlib.sha256(b"\1" + a + b).digest()
            for a, b in zip(leaves[::2], leaves[1::2], strict=True)
        ]
    return leaves[0]


def pad(leaves):
    """Add decoys and shuffle, so a block shows neither how many messages it has nor their order."""
    size = MIN_LEAVES
    while size < len(leaves):
        size *= 2
    leaves = leaves + [secrets.token_bytes(32) for _ in range(size - len(leaves))]
    random.SystemRandom().shuffle(leaves)
    return leaves


def is_mined(block_hash):
    return int.from_bytes(block_hash) >> (256 - BITS) == 0


def mine(height, prev, root, time):
    nonce = 0
    while True:
        raw = Header(height, prev, root, time, nonce).pack()
        if is_mined(hashlib.sha256(raw).digest()):
            return raw
        nonce += 1


# OpenTimestamps. These block, so call them from a thread.


def load_proof(proof):
    return DetachedTimestampFile.deserialize(BytesDeserializationContext(proof))


def dump_proof(detached):
    out = BytesSerializationContext()
    detached.serialize(out)
    return out.getbytes()


def anchor(raw):
    """Ask public calendars to put this header's hash in Bitcoin. Returns an .ots file or None."""
    stamp = Timestamp(hashlib.sha256(raw).digest())
    found = False
    for url in CALENDARS:
        try:
            stamp.merge(RemoteCalendar(url, user_agent="llunchat").submit(stamp.msg, timeout=10))
            found = True
        except Exception as e:  # a public service answering anything at all must not stop us
            log.warning("Calendar %s failed: %s", url, type(e).__name__)
    return dump_proof(DetachedTimestampFile(OpSHA256(), stamp)) if found else None


def pending(stamp):
    for attestation in stamp.attestations:
        if isinstance(attestation, PendingAttestation):
            yield stamp, attestation.uri
    for child in stamp.ops.values():
        yield from pending(child)


def upgrade(proof):
    """Fetch the Bitcoin part of a proof, if it exists by now."""
    detached = load_proof(proof)
    for stamp, uri in list(pending(detached.timestamp)):
        if uri not in CALENDARS:
            continue
        try:
            stamp.merge(RemoteCalendar(uri, user_agent="llunchat").get_timestamp(stamp.msg, timeout=10))
        except Exception as e:  # usually "not yet"
            log.info("No Bitcoin proof from %s yet: %s", uri, type(e).__name__)
    return dump_proof(detached)


def bitcoin_height(proof):
    heights = [
        attestation.height
        for _, attestation in load_proof(proof).timestamp.all_attestations()
        if isinstance(attestation, BitcoinBlockHeaderAttestation)
    ]
    return min(heights, default=None)

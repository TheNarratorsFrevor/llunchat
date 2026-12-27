"""One of three key nodes. No node, and no file anywhere, ever holds the whole key.

Env: NODE_INDEX (1-3), NODE_KEY (64 hex digits, shared only with the bot), NODE_PATH, PORT.
Each node has its own NODE_KEY, so that one node cannot pose as the bot to another.
"""

import datetime
import functools
import hashlib
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler

from nacl.exceptions import CryptoError
from nacl.public import Box, PrivateKey, PublicKey
from nacl.secret import SecretBox
from nacl.signing import SigningKey

import chain
import oprf
import web

RETENTION_DAYS = 90
RATE, BURST = 2, 200  # evaluations per second: trying every Telegram id would take a century
MAX_BODY = 1 << 20
BLOCK_CONTEXT = b"llunchat block:"


class Refused(Exception):
    pass


def require(condition, why):
    if not condition:
        raise Refused(why)


def today():
    return datetime.datetime.now(datetime.UTC).date()


class Node:
    def __init__(self, index, path, key):
        self.index, self.path = index, path
        self.wire = SecretBox(key)
        self.lock = threading.Lock()
        self.tokens, self.refilled = BURST, time.monotonic()
        try:
            with open(path) as f:
                self.state = json.load(f)
        except FileNotFoundError:
            self.state = {
                "box": bytes(PrivateKey.generate()).hex(),
                "sign": bytes(SigningKey.generate()).hex(),
                "key": None,
                "unconfirmed": None,
                "days": {},
                "ledger": None,
                "block": None,
            }
            self.save()
        self.box = PrivateKey(bytes.fromhex(self.state["box"]))
        self.sign = SigningKey(bytes.fromhex(self.state["sign"]))

    def save(self):
        temporary = f"{self.path}.tmp"
        with open(temporary, "w", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
            json.dump(self.state, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, self.path)

    def handle(self, body):
        """Decrypt a request, run it, encrypt the answer. Raises CryptoError for outsiders."""
        request = json.loads(self.wire.decrypt(body))
        op = request["op"]
        with self.lock:
            try:
                require(op in OPERATIONS, "unknown operation")
                self.expire_days()
                reply = getattr(self, op)(**request["args"])
            except Refused as e:
                reply = {"error": str(e)}
            except (CryptoError, KeyError, RuntimeError, TypeError, ValueError):
                reply = {"error": "malformed request"}
        # Echoing the nonce ties this answer to this request.
        return self.wire.encrypt(json.dumps({"nonce": request["nonce"], "reply": reply}).encode())

    def expire_days(self):
        oldest = str(today() - datetime.timedelta(days=RETENTION_DAYS))
        expired = [day for day in self.state["days"] if day < oldest]
        for day in expired:
            del self.state["days"][day]
        if expired:
            self.save()

    def info(self):
        return {
            "box": bytes(self.box.public_key).hex(),
            "sign": bytes(self.sign.verify_key).hex(),
            "public": self.state["key"] and self.state["key"]["public"],
            "ledger": self.state["ledger"],
            "block": self.state["block"],
            "days": list(self.state["days"]),
        }

    # Key generation, once: every node deals a random line to the others. The key is the sum of
    # where the lines start, and a node's share is the sum of their values at its index.

    def deal(self, peers):
        require(not self.state["key"], "already has a key")
        start, slope = oprf.random_scalar(), oprf.random_scalar()
        commits = [oprf.base(start).hex(), oprf.base(slope).hex()]
        return {
            str(j): Box(self.box, PublicKey(bytes.fromhex(peers[str(j)])))
            .encrypt(
                json.dumps(
                    {"to": j, "commits": commits, "share": (start + slope * j) % oprf.L}
                ).encode()
            )
            .hex()
            for j in oprf.NODES
        }

    def finish(self, peers, deals):
        require(not self.state["key"], "already has a key")
        require(peers[str(self.index)] == bytes(self.box.public_key).hex(), "wrong peers")
        share, starts, slopes = 0, [], []
        for dealer in map(str, oprf.NODES):
            box = Box(self.box, PublicKey(bytes.fromhex(peers[dealer])))
            deal = json.loads(box.decrypt(bytes.fromhex(deals[dealer])))
            require(deal["to"] == self.index, "misdirected deal")
            start, slope = map(bytes.fromhex, deal["commits"])
            require(oprf.is_point(start) and oprf.is_point(slope), "bad deal")
            expected = oprf.add(start, oprf.mul(self.index, slope))
            require(oprf.base(deal["share"]) == expected, "bad deal")
            share = (share + deal["share"]) % oprf.L
            starts.append(start)
            slopes.append(slope)
        start, slope = functools.reduce(oprf.add, starts), functools.reduce(oprf.add, slopes)
        keys = {str(j): oprf.add(start, oprf.mul(j, slope)).hex() for j in oprf.NODES}
        self.state["unconfirmed"] = {
            "share": share,
            "public": {"group": start.hex(), "keys": keys},
        }
        self.save()
        return self.state["unconfirmed"]["public"]

    def commit(self, public):
        """Keep the share made with these public keys. From then on it never changes."""
        if self.state["key"]:
            require(self.state["key"]["public"] == public, "has another key")
        else:
            made = self.state["unconfirmed"]
            require(made and made["public"] == public, "never finished this key")
            self.state.update(key=made, unconfirmed=None)
            self.save()
        return {}

    def evaluate(self, point):
        point = bytes.fromhex(point)
        require(self.state["key"], "no key yet")
        require(oprf.is_point(point), "bad point")
        now = time.monotonic()
        self.tokens = min(BURST, self.tokens + (now - self.refilled) * RATE)
        self.refilled = now
        require(self.tokens >= 1, "too many requests")
        self.tokens -= 1
        result, c, s = oprf.prove(self.state["key"]["share"], point)
        return {"result": result.hex(), "c": c, "s": s}

    # Day keys: routing data becomes unreadable everywhere once these are deleted.

    def put_day(self, day, share, check):
        age = (today() - datetime.date.fromisoformat(day)).days
        require(-1 <= age <= RETENTION_DAYS, "day is over")
        # A new day's key may need a second try. After that, only gaps can be filled.
        require(abs(age) <= 1 or day not in self.state["days"], "already has this day")
        self.state["days"][day] = {"share": share, "check": check}
        self.save()
        return {}

    def get_day(self, day):
        return {"day": self.state["days"].get(day)}

    # The bot's database fingerprint. The count only goes up, so an old copy is noticed.

    def record(self, count, digest, previous):
        last = self.state["ledger"]
        if last:
            require(count >= last["count"], "database is older than recorded")
            if count == last["count"]:  # a retry of a change that was never saved
                require(previous == last["previous"], "database history changed")
            elif count == last["count"] + 1:
                require(previous == last["digest"], "database history changed")
        self.state["ledger"] = {"count": count, "digest": digest, "previous": previous}
        self.save()
        return {}

    # Co-signing blocks. A node never signs two blocks at one height.

    def witness(self, headers):
        last = self.state["block"] or {"height": 0, "hash": bytes(32).hex()}
        signatures = {}
        for raw in map(bytes.fromhex, headers):
            header, block_hash = chain.Header.unpack(raw), hashlib.sha256(raw).digest()
            if header.height == last["height"]:
                require(block_hash.hex() == last["hash"], "chain was rewritten")
            elif header.height < last["height"]:
                raise Refused("already signed past this block")
            elif header.height > last["height"] + 1:
                return {"behind": last["height"], "signatures": {}}
            else:
                require(header.prev.hex() == last["hash"], "chain was rewritten")
                require(chain.is_mined(block_hash), "no proof of work")
                last = {"height": header.height, "hash": block_hash.hex()}
            signatures[str(header.height)] = self.sign.sign(BLOCK_CONTEXT + block_hash).signature.hex()
        self.state["block"] = last
        self.save()  # before answering: a signature must never outlive the memory of it
        return {"signatures": signatures}


OPERATIONS = {
    "info", "deal", "finish", "commit", "evaluate", "put_day", "get_day", "record", "witness",
}  # fmt: skip


def serve(node, port):
    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def do_POST(self):
            try:
                size = int(self.headers.get("Content-Length", 0))
                if not 0 < size <= MAX_BODY:
                    raise ValueError
                reply = node.handle(self.rfile.read(size))
            except (CryptoError, ValueError, KeyError, TypeError):
                self.send_error(400)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args):
            pass

    return web.Server(("", port), Handler)


if __name__ == "__main__":
    os.umask(0o077)
    index = int(os.environ["NODE_INDEX"])
    if index not in oprf.NODES:
        raise SystemExit("NODE_INDEX must be 1, 2 or 3")
    node = Node(
        index,
        os.environ.get("NODE_PATH", f"node{index}.key"),
        bytes.fromhex(os.environ["NODE_KEY"]),
    )
    serve(node, int(os.environ.get("PORT", 9000))).serve_forever()

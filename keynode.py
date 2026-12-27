"""The key node: holds the secrets that a copy of the bot's database must not contain.

Run it on another machine than the bot if you can. It never sees who or what it is asked about.

Env: NODE_KEY (64 hex digits, shared with the bot), NODE_PATH, PORT.
"""

import datetime
import hashlib
import json
import os
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler

from nacl.exceptions import CryptoError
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
    def __init__(self, path, key):
        self.path = path
        self.wire = SecretBox(key)
        self.lock = threading.Lock()
        self.tokens, self.refilled = BURST, time.monotonic()
        try:
            with open(path) as f:
                self.state = json.load(f)
        except FileNotFoundError:
            self.state = {
                "secret": oprf.random_scalar(),
                "sign": bytes(SigningKey.generate()).hex(),
                "days": {},
                "ledger": None,
                "block": None,
            }
            self.save()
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
            "public": oprf.base(self.state["secret"]).hex(),
            "sign": bytes(self.sign.verify_key).hex(),
            "ledger": self.state["ledger"],
            "block": self.state["block"],
        }

    def evaluate(self, point):
        point = bytes.fromhex(point)
        require(oprf.is_point(point), "bad point")
        now = time.monotonic()
        self.tokens = min(BURST, self.tokens + (now - self.refilled) * RATE)
        self.refilled = now
        require(self.tokens >= 1, "too many requests")
        self.tokens -= 1
        result, c, s = oprf.prove(self.state["secret"], point)
        return {"result": result.hex(), "c": c, "s": s}

    def day_key(self, day):
        """The key for one day's buttons. Once deleted, they can't be read anywhere."""
        days = self.state["days"]
        age = (today() - datetime.date.fromisoformat(day)).days
        if day not in days and abs(age) <= 1:
            days[day] = secrets.token_hex(32)
            self.save()
        return {"key": days.get(day)}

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

    # Co-signing blocks. The node never signs two blocks at one height.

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


OPERATIONS = {"info", "evaluate", "day_key", "record", "witness"}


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
    node = Node(os.environ.get("NODE_PATH", "node.key"), bytes.fromhex(os.environ["NODE_KEY"]))
    serve(node, int(os.environ.get("PORT", 9000))).serve_forever()

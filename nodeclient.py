"""The bot's side of the key node."""

import datetime
import hashlib
import json
import secrets

import httpx
from nacl.exceptions import BadSignatureError, CryptoError
from nacl.secret import SecretBox
from nacl.signing import VerifyKey

import chain
import oprf
from keynode import BLOCK_CONTEXT, RETENTION_DAYS, today


class Unavailable(Exception):
    """The key node is down, refused, or gave a wrong answer."""


class NodeClient:
    def __init__(self, url, key):
        self.url = url
        self.wire = SecretBox(key)
        self.http = httpx.AsyncClient(timeout=5)
        self.config = None  # {"public", "sign"}, plus "resume" after a restore; in the database
        self.day_keys = {}

    async def post(self, body):
        response = await self.http.post(self.url, content=body)
        response.raise_for_status()
        return response.content

    async def call(self, op, **args):
        nonce = secrets.token_hex(16)
        request = json.dumps({"nonce": nonce, "op": op, "args": args}).encode()
        try:
            answer = json.loads(self.wire.decrypt(await self.post(self.wire.encrypt(request))))
            if answer["nonce"] != nonce:
                raise ValueError("answer to another request")
            if "error" in answer["reply"]:
                raise ValueError(answer["reply"]["error"])
            return answer["reply"]
        except (httpx.HTTPError, CryptoError, KeyError, TypeError, ValueError) as e:
            raise Unavailable(f"{op}: {e or type(e).__name__}") from e

    async def evaluate(self, data):
        """A keyed hash of `data` that only the node can compute, though it never sees `data`."""
        blind = oprf.random_scalar()
        point = oprf.mul(blind, oprf.hash_point(data))
        reply = await self.call("evaluate", point=point.hex())
        result = bytes.fromhex(reply["result"])
        # Without this check, a node with another key would quietly change every #id.
        if not oprf.verify(
            bytes.fromhex(self.config["public"]), point, result, reply["c"], reply["s"]
        ):
            raise Unavailable("evaluate: wrong key")
        result = oprf.mul(pow(blind, -1, oprf.L), result)
        return hashlib.sha512(b"llunchat oprf:" + result + data).digest()

    async def day_key(self, day):
        """The key for one day's buttons, or None if it has been destroyed."""
        oldest = str(today() - datetime.timedelta(days=RETENTION_DAYS))
        for expired in [d for d in self.day_keys if d < oldest]:
            del self.day_keys[expired]
        if day not in self.day_keys:
            key = (await self.call("day_key", day=day))["key"]
            if key is None:
                return None
            self.day_keys[day] = bytes.fromhex(key)
        return self.day_keys[day]

    async def witness(self, newest, headers):
        """Have the node sign the chain up to the raw header `newest`.

        `headers(after)` returns the next raw headers above a height, if the node missed some.
        Returns {height: signature}.
        """
        top = chain.Header.unpack(newest).height
        key = VerifyKey(bytes.fromhex(self.config["sign"]))
        batch, signatures = [newest], {}
        reply = await self.call("witness", headers=[newest.hex()])
        if "behind" in reply:
            batch = headers(reply["behind"])
            reply = await self.call("witness", headers=[raw.hex() for raw in batch])
        while True:
            for raw in batch:
                height = chain.Header.unpack(raw).height
                signature = reply["signatures"].get(str(height), "")
                try:
                    message = BLOCK_CONTEXT + hashlib.sha256(raw).digest()
                    key.verify(message, bytes.fromhex(signature))
                except (BadSignatureError, ValueError) as e:
                    raise Unavailable("witness: bad signature") from e
                signatures[height] = signature
            if height >= top:
                return signatures
            batch = headers(height)
            reply = await self.call("witness", headers=[raw.hex() for raw in batch])

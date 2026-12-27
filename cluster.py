"""The bot's side of the key nodes. Everything here works with one node down."""

import asyncio
import datetime
import hashlib
import itertools
import json
import logging
import secrets

import httpx
from nacl.exceptions import BadSignatureError, CryptoError
from nacl.secret import SecretBox
from nacl.signing import VerifyKey

import chain
import oprf
from keynode import BLOCK_CONTEXT, RETENTION_DAYS, today

log = logging.getLogger("llunchat.cluster")


class Unavailable(Exception):
    """Fewer than two nodes gave a good answer."""


def fits(value, shape):
    """Does an answer look right? A type, a list of allowed shapes, or a dict to look inside.

    {str: shape} means any keys.
    """
    if isinstance(shape, list):
        return any(fits(value, option) for option in shape)
    if isinstance(shape, dict):
        if type(value) is not dict:
            return False
        if str in shape:
            return all(fits(v, shape[str]) for v in value.values())
        return all(name in value and fits(value[name], s) for name, s in shape.items())
    if shape is int:
        return type(value) is int and 0 <= value < 2**256
    return type(value) is shape


NOTHING = type(None)
PUBLIC = {"group": str, "keys": {str(i): str for i in oprf.NODES}}
ANSWERS = {
    "info": {
        "box": str,
        "sign": str,
        "public": [NOTHING, PUBLIC],
        "ledger": [NOTHING, {"count": int, "digest": str, "previous": str}],
        "block": [NOTHING, {"height": int, "hash": str}],
        "days": list,
    },
    "deal": {str(i): str for i in oprf.NODES},
    "finish": PUBLIC,
    "evaluate": {"result": str, "c": int, "s": int},
    "get_day": {"day": [NOTHING, {"share": int, "check": str}]},
    "witness": [{"signatures": {str: str}, "behind": int}, {"signatures": {str: str}}],
}


def agreed(values):
    """The value that at least two nodes gave, if any."""
    return next((v for v in values if v and values.count(v) >= oprf.THRESHOLD), None)


class Cluster:
    def __init__(self, urls, keys):
        if len(urls) != len(oprf.NODES) or len(keys) != len(oprf.NODES):
            raise SystemExit("KEY_NODES and NODE_KEYS must each list exactly three")
        self.urls = dict(zip(oprf.NODES, urls))
        self.wires = dict(zip(oprf.NODES, map(SecretBox, keys)))
        self.http = httpx.AsyncClient(timeout=5)
        self.config = None  # {"public", "sign"}, plus "resume" after a restore; in the database
        self.day_keys = {}
        self.day_lock = asyncio.Lock()
        self.tasks = set()

    async def post(self, i, body):
        response = await self.http.post(self.urls[i], content=body)
        response.raise_for_status()
        return response.content

    async def call(self, i, op, **args):
        """One node's answer, or None if it is down, refuses or talks nonsense."""
        nonce = secrets.token_hex(16)
        request = json.dumps({"nonce": nonce, "op": op, "args": args}).encode()
        try:
            answer = json.loads(self.wires[i].decrypt(await self.post(i, self.wires[i].encrypt(request))))
            if answer["nonce"] != nonce:
                raise ValueError("answer to another request")
            if "error" in answer["reply"]:
                raise ValueError(answer["reply"]["error"])
            if not fits(answer["reply"], ANSWERS.get(op, {})):
                raise ValueError("malformed answer")
            return answer["reply"]
        except (httpx.HTTPError, CryptoError, KeyError, TypeError, ValueError) as e:
            log.warning("Key node %d, %s: %s", i, op, e or type(e).__name__)
            return None

    async def all(self, op, **args):
        replies = await asyncio.gather(*(self.call(i, op, **args) for i in oprf.NODES))
        return {i: r for i, r in zip(oprf.NODES, replies) if r is not None}

    async def quorum(self, op, good=lambda i, reply: True, **args):
        """The first two good answers. The slowest node is still told, in the background."""

        async def ask(i):
            return i, await self.call(i, op, **args)

        tasks = [asyncio.create_task(ask(i)) for i in oprf.NODES]
        self.tasks.update(tasks)
        for task in tasks:
            task.add_done_callback(self.tasks.discard)
        replies = {}
        for next_done in asyncio.as_completed(tasks):
            i, reply = await next_done
            if reply is None:
                continue
            try:
                if not good(i, reply):
                    raise ValueError
            except (KeyError, RuntimeError, TypeError, ValueError):
                log.error("Key node %d gave a wrong answer to %s", i, op)
                continue
            replies[i] = reply
            if len(replies) == oprf.THRESHOLD:
                return replies
        raise Unavailable(op)

    async def create_key(self, save):
        """Have the three nodes make the key together. All of them must be up, this once."""
        infos = await self.all("info")
        if len(infos) < len(oprf.NODES):
            raise Unavailable("creating the key")
        peers = {str(i): info["box"] for i, info in infos.items()}
        dealt = await self.all("deal", peers=peers)
        if len(dealt) < len(oprf.NODES):
            raise Unavailable("deal")

        async def finish(i):
            deals = {str(d): deal[str(i)] for d, deal in dealt.items()}
            return await self.call(i, "finish", peers=peers, deals=deals)

        finished = await asyncio.gather(*map(finish, oprf.NODES))
        if not finished[0] or any(public != finished[0] for public in finished):
            raise Unavailable("finish")
        self.check_public(finished[0])
        await save({"public": finished[0], "sign": {str(i): infos[i]["sign"] for i in oprf.NODES}})
        await self.confirm_key()

    def check_public(self, public):
        points = {i: bytes.fromhex(public["keys"][str(i)]) for i in oprf.NODES}
        for pair in ((1, 2), (1, 3), (2, 3)):
            if oprf.join_points({i: points[i] for i in pair}).hex() != public["group"]:
                raise Unavailable("the shares don't fit together")

    async def confirm_key(self):
        """Tell the nodes that the key is saved. Harmless to repeat."""
        confirmed = await self.all("commit", public=self.config["public"])
        if len(confirmed) < oprf.THRESHOLD:
            raise Unavailable("commit")

    async def evaluate(self, data):
        """A keyed hash of `data` that takes two nodes to compute and that no node can see."""
        blind, keys = oprf.random_scalar(), self.config["public"]["keys"]
        point = oprf.mul(blind, oprf.hash_point(data))

        def good(i, r):
            result = bytes.fromhex(r["result"])
            return oprf.verify(bytes.fromhex(keys[str(i)]), point, result, r["c"], r["s"])

        replies = await self.quorum("evaluate", good, point=point.hex())
        joined = oprf.join_points({i: bytes.fromhex(r["result"]) for i, r in replies.items()})
        result = oprf.mul(pow(blind, -1, oprf.L), joined)
        return hashlib.sha512(b"llunchat oprf:" + result + data).digest()

    async def day_key(self, day):
        """The key for one day's buttons, or None if it has been destroyed."""
        async with self.day_lock:
            if day not in self.day_keys:
                key = await self.find_day_key(day)
                if key is None:
                    return None
                self.day_keys[day] = key
            return self.day_keys[day]

    async def find_day_key(self, day):
        replies = await self.all("get_day", day=day)
        if len(replies) < oprf.THRESHOLD:
            raise Unavailable("day key")
        shares = {i: reply["day"] for i, reply in replies.items() if reply["day"]}
        for pair in itertools.combinations(shares, oprf.THRESHOLD):
            checks = {shares[i]["check"] for i in pair}
            line = {i: shares[i]["share"] for i in pair}
            key = oprf.to_bytes(oprf.join(line))
            if checks == {hashlib.sha256(key).hexdigest()}:
                for i in replies:  # a node that was down when the key was made gets its share now
                    if i not in shares:
                        share = oprf.join(line, at=i)
                        await self.call(i, "put_day", day=day, share=share, check=checks.pop())
                        break
                return key
        checks = [share["check"] for share in shares.values()]
        if len(set(checks)) < len(checks) or (shares and len(replies) < len(oprf.NODES)):
            raise Unavailable("day key")  # it exists, but can't be put together right now
        if day != str(today()):
            return None
        secret = oprf.random_scalar()
        key = oprf.to_bytes(secret)
        check, split = hashlib.sha256(key).hexdigest(), oprf.split(secret)
        stored = await asyncio.gather(
            *(self.call(i, "put_day", day=day, share=split[i], check=check) for i in oprf.NODES)
        )
        if sum(reply is not None for reply in stored) < oprf.THRESHOLD:
            raise Unavailable("day key")
        return key

    async def maintain(self):
        """Forget expired day keys, and give a node that was away the shares it missed."""
        await self.confirm_key()
        oldest = str(today() - datetime.timedelta(days=RETENTION_DAYS))
        self.day_keys = {day: key for day, key in self.day_keys.items() if day >= oldest}
        held = [set(map(str, info["days"])) for info in (await self.all("info")).values()]
        for day in set().union(*held):
            if day >= oldest and sum(day in days for days in held) == oprf.THRESHOLD < len(held):
                async with self.day_lock:
                    await self.find_day_key(day)

    async def witness(self, newest, headers):
        """Have the nodes sign the chain up to the raw header `newest`.

        `headers(after)` returns the next raw headers above a height, for a node that missed some.
        Returns {height: {node: signature}}.
        """
        top = chain.Header.unpack(newest).height

        async def ask(i):
            batch, signed = [newest], {}
            while batch:
                reply = await self.call(i, "witness", headers=[raw.hex() for raw in batch])
                if reply and "behind" in reply and batch == [newest] and reply["behind"] < top - 1:
                    batch = headers(reply["behind"])
                    continue
                if not reply or "behind" in reply:
                    break
                for raw in batch:
                    height = chain.Header.unpack(raw).height
                    signature = reply["signatures"].get(str(height), "")
                    try:
                        VerifyKey(bytes.fromhex(self.config["sign"][str(i)])).verify(
                            BLOCK_CONTEXT + hashlib.sha256(raw).digest(), bytes.fromhex(signature)
                        )
                    except (BadSignatureError, ValueError):
                        log.error("Key node %d gave a bad signature", i)
                        return signed
                    signed[height] = signature
                batch = headers(height) if height < top else []
            return signed

        signatures = {}
        for i, signed in zip(oprf.NODES, await asyncio.gather(*map(ask, oprf.NODES))):
            for height, signature in signed.items():
                signatures.setdefault(height, {})[str(i)] = signature
        return signatures

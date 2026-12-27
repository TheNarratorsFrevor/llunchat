"""The bot's side of the key nodes. Everything here works with one node down."""

import asyncio
import datetime
import hashlib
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


class Cluster:
    def __init__(self, urls, key):
        if len(urls) != len(oprf.NODES):
            raise SystemExit("KEY_NODES must list exactly three URLs")
        self.urls = dict(zip(oprf.NODES, urls))
        self.wire = SecretBox(key)
        self.http = httpx.AsyncClient(timeout=5)
        self.lock = asyncio.Lock()  # no evaluation while the shares are being swapped
        self.config = None  # {"epoch", "group", "keys", "sign", "day"}, kept in the database
        self.day_keys = {}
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
            answer = json.loads(self.wire.decrypt(await self.post(i, self.wire.encrypt(request))))
            if answer["nonce"] != nonce:
                raise ValueError("answer to another request")
            if "error" in answer["reply"]:
                raise ValueError(answer["reply"]["error"])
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

    async def new_epoch(self, save):
        """Create the key, which needs all three nodes, or give every node a fresh share of it."""
        async with self.lock:
            old = self.config
            infos = await self.all("info")
            epoch = old["epoch"] + 1 if old else 1
            dealers = [i for i, info in infos.items() if info["epoch"] == epoch - 1]
            wanted = oprf.THRESHOLD if old else len(oprf.NODES)
            if len(dealers) < wanted:
                raise Unavailable("new epoch")
            dealers = dealers[:wanted]
            peers = {str(i): info["box"] for i, info in infos.items()}
            dealt = await asyncio.gather(
                *(self.call(i, "deal", epoch=epoch, peers=peers, dealers=dealers) for i in dealers)
            )
            if None in dealt:
                raise Unavailable("deal")

            async def finish(i):
                deals = {str(d): deal[str(i)] for d, deal in zip(dealers, dealt)}
                return await self.call(i, "finish", epoch=epoch, peers=peers, deals=deals)

            finished = [r for r in await asyncio.gather(*map(finish, infos)) if r]
            if len(finished) < wanted:
                raise Unavailable("finish")
            if any(reply != finished[0] for reply in finished):
                raise Unavailable("nodes disagree about the new shares")
            keys, group = finished[0]["keys"], finished[0]["group"]
            points = {i: bytes.fromhex(keys[str(i)]) for i in oprf.NODES}
            for pair in ((1, 2), (1, 3), (2, 3)):
                if oprf.join_points({i: points[i] for i in pair}).hex() != group:
                    raise Unavailable("the new shares don't fit together")
            if old and group != old["group"]:
                raise Unavailable("a refresh tried to change the key")
            config = {
                "epoch": epoch,
                "group": group,
                "keys": keys,
                "sign": old["sign"] if old else {str(i): infos[i]["sign"] for i in oprf.NODES},
                "day": str(today()),
            }
            await save(config)  # nodes keep both shares until told that this is saved
            self.config = config
            await self.all("commit", epoch=epoch)

    async def maintain(self, save):
        """Finish an interrupted switch. Refresh the shares daily, or to let a node rejoin."""
        epoch = self.config["epoch"]
        await self.all("commit", epoch=epoch)
        oldest = str(today() - datetime.timedelta(days=RETENTION_DAYS))
        self.day_keys = {day: key for day, key in self.day_keys.items() if day >= oldest}
        behind = any(info["epoch"] < epoch for info in (await self.all("info")).values())
        if behind or self.config["day"] != str(today()):
            await self.new_epoch(save)

    async def evaluate(self, data):
        """A keyed hash of `data` that takes two nodes to compute and that no node can see."""
        async with self.lock:
            blind, keys = oprf.random_scalar(), self.config["keys"]
            point = oprf.mul(blind, oprf.hash_point(data))

            def good(i, r):
                result = bytes.fromhex(r["result"])
                return oprf.verify(bytes.fromhex(keys[str(i)]), point, result, r["c"], r["s"])

            replies = await self.quorum(
                "evaluate", good, epoch=self.config["epoch"], point=point.hex()
            )
        joined = oprf.join_points({i: bytes.fromhex(r["result"]) for i, r in replies.items()})
        result = oprf.mul(pow(blind, -1, oprf.L), joined)
        return hashlib.sha512(b"llunchat oprf:" + result + data).digest()

    async def day_key(self, day):
        """The key for one day's buttons, or None if it has been destroyed."""
        if day in self.day_keys:
            return self.day_keys[day]
        replies = await self.all("get_day", day=day)
        if len(replies) < oprf.THRESHOLD:
            raise Unavailable("day key")
        shares = {}
        for i, reply in replies.items():
            if reply["day"]:
                shares.setdefault(reply["day"]["check"], {})[i] = reply["day"]["share"]
        key = None
        for check, found in shares.items():
            if len(found) >= oprf.THRESHOLD:
                joined = oprf.to_bytes(oprf.join(found))
                if hashlib.sha256(joined).hexdigest() == check:
                    key = joined
        if key is None and shares and len(replies) < len(oprf.NODES):
            raise Unavailable("day key")  # the missing node may hold the other half
        if key is None:
            if day != str(today()):
                return None
            secret = oprf.random_scalar()
            key = oprf.to_bytes(secret)
            check = hashlib.sha256(key).hexdigest()
            split = oprf.split(secret)
            stored = await asyncio.gather(
                *(self.call(i, "put_day", day=day, share=split[i], check=check) for i in oprf.NODES)
            )
            if sum(reply is not None for reply in stored) < oprf.THRESHOLD:
                raise Unavailable("day key")
        self.day_keys[day] = key
        return key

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
                batch = headers(height)
            return signed

        signatures = {}
        for i, signed in zip(oprf.NODES, await asyncio.gather(*map(ask, oprf.NODES))):
            for height, signature in signed.items():
                signatures.setdefault(height, {})[str(i)] = signature
        return signatures

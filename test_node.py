import hashlib
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

import httpx
from nacl.exceptions import CryptoError

import chain
import oprf
from keynode import Node, Refused, today
from ledger import Ledger, Tampered, row_point
from nodeclient import NodeClient, Unavailable

KEY = b"k" * 32
SECRET = b"p" * 32


class LocalNode(NodeClient):
    """A real key node, without the network."""

    def __init__(self, folder):
        super().__init__("", KEY)
        self.path, self.down = Path(folder, "node.key"), False
        self.restart()

    def restart(self):
        self.node = Node(self.path, KEY)

    async def post(self, body):
        if self.down:
            raise httpx.ConnectError("down")
        return self.node.handle(body)


class NodeTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.client = LocalNode(folder.name)
        self.client.config = await self.client.call("info")

    async def test_answers_survive_a_restart(self):
        before = await self.client.evaluate(b"x")
        self.assertNotEqual(before, await self.client.evaluate(b"y"))
        self.client.restart()
        self.assertEqual(before, await self.client.evaluate(b"x"))

    async def test_node_with_another_key_is_noticed(self):
        self.client.path.unlink()
        self.client.restart()
        with self.assertRaises(Unavailable):
            await self.client.evaluate(b"x")

    async def test_node_limits_guessing(self):
        node = self.client.node
        node.tokens, point = 1, oprf.hash_point(b"x").hex()
        node.evaluate(point)
        with self.assertRaises(Refused):
            node.evaluate(point)

    async def test_day_key_is_destroyed_on_time(self):
        day = str(today())
        key = await self.client.day_key(day)
        self.client.day_keys.clear()
        self.client.restart()
        self.assertEqual(key, await self.client.day_key(day))
        self.client.node.state["days"]["2000-01-01"] = "00" * 32
        self.client.node.save()
        self.assertIsNone(await self.client.day_key("2000-01-01"))
        self.assertNotIn("2000-01-01", self.client.path.read_text())

    async def test_outsiders_and_nonsense_are_turned_away(self):
        with self.assertRaises(CryptoError):
            self.client.node.handle(b"x" * 100)
        for op, args in (("save", {}), ("evaluate", {"point": "00" * 32}), ("evaluate", {})):
            with self.assertRaises(Unavailable):
                await self.client.call(op, **args)

    async def test_node_refuses_a_rewritten_chain_and_catches_up(self):
        def block(height, prev, text):
            return chain.mine(height, prev, hashlib.sha256(text).digest(), 0)

        blocks, prev = [], bytes(32)
        for height in (1, 2, 3):
            blocks.append(block(height, prev, b"real"))
            prev = hashlib.sha256(blocks[-1]).digest()
        forged = block(3, hashlib.sha256(blocks[1]).digest(), b"forged")

        def headers(after):
            return blocks[after : after + 1]

        self.assertEqual(set(await self.client.witness(blocks[0], headers)), {1})
        self.assertEqual(set(await self.client.witness(blocks[2], headers)), {2, 3})
        with self.assertRaises(Unavailable):
            await self.client.witness(forged, headers)


class LedgerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name, "test.db")
        self.node = LocalNode(folder.name)
        self.ledger = self.open()
        await self.ledger.verify()
        await self.ledger.change(add=[("blocks", ("AAAAAAAAAA", 1))])
        await self.ledger.change(add=[("blocks", ("BBBBBBBBBB", 1))])

    def open(self):
        ledger = Ledger(self.path, self.node, SECRET)
        self.addCleanup(ledger.close)
        return ledger

    async def test_normal_restart(self):
        await self.open().verify()

    async def test_edits_are_noticed(self):
        for edit in (
            "DELETE FROM blocks WHERE thread LIKE 'A%'",
            "UPDATE blocks SET by_owner = 0 WHERE thread LIKE 'B%'",
            "INSERT INTO blocks VALUES ('CCCCCCCCCC', 1)",
        ):
            with self.subTest(edit):
                other = sqlite3.connect(self.path)
                other.execute(edit)
                other.commit()
                other.close()
                with self.assertRaises(Tampered):
                    await self.open().verify()
        with self.assertRaises(Tampered):
            await self.ledger.audit()
        with self.assertRaises(Tampered):
            await self.ledger.change(add=[("blocks", ("DDDDDDDDDD", 1))])

    async def test_old_copy_is_noticed_unless_accepted(self):
        copy = f"{self.path}.copy"
        shutil.copy(self.path, copy)
        for name in "DE":
            await self.ledger.change(add=[("blocks", (name * 10, 1))])
        shutil.copy(copy, self.path)
        with self.assertRaises(Tampered):
            await self.open().verify()
        restored = self.open()
        await restored.verify(accept=True)
        await restored.change(add=[("blocks", ("FFFFFFFFFF", 1))])
        await self.open().verify()

    async def test_deleted_database_is_noticed(self):
        self.path.unlink()
        with self.assertRaises(Tampered):
            await self.open().verify()

    async def test_stopping_between_record_and_save_is_fine(self):
        await self.ledger.record(self.ledger.count + 1, oprf.hash_point(b"?"), self.ledger.digest)
        restarted = self.open()
        await restarted.verify()
        await restarted.change(add=[("blocks", ("DDDDDDDDDD", 1))])
        await self.open().verify()

    async def test_change_that_was_recorded_but_not_saved_causes_no_trouble(self):
        await self.ledger.record(self.ledger.count + 1, oprf.hash_point(b"?"), self.ledger.digest)
        await self.ledger.change(add=[("blocks", ("DDDDDDDDDD", 1))])
        await self.open().verify()

    async def test_node_cannot_guess_rows(self):
        self.assertNotEqual(
            row_point(b"a" * 32, "blocks", ("AAAAAAAAAA", 1)),
            row_point(b"b" * 32, "blocks", ("AAAAAAAAAA", 1)),
        )

    async def test_nothing_is_saved_without_the_node(self):
        self.node.down = True
        with self.assertRaises(Unavailable):
            await self.ledger.change(add=[("blocks", ("DDDDDDDDDD", 1))])
        self.assertFalse(self.ledger.has("blocks", ("DDDDDDDDDD", 1)))
        self.assertEqual(self.ledger.count, 2)


if __name__ == "__main__":
    unittest.main()

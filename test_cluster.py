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
from cluster import ANSWERS, Cluster, Unavailable, fits
from keynode import Node, Refused, today
from ledger import Ledger, Tampered, row_point

KEYS = [bytes([i]) * 32 for i in oprf.NODES]
SECRET = b"p" * 32


class LocalCluster(Cluster):
    """Three real nodes, without the network."""

    def __init__(self, folder):
        super().__init__(["", "", ""], KEYS)
        self.folder, self.down = folder, set()
        self.forge = {}  # {node: function that changes its answers}
        self.restart()

    def restart(self):
        self.nodes = {i: Node(i, f"{self.folder}/node{i}.key", KEYS[i - 1]) for i in oprf.NODES}

    async def post(self, i, body):
        if i in self.down:
            raise httpx.ConnectError("down")
        return self.nodes[i].handle(body)

    async def call(self, i, op, **args):
        reply = await super().call(i, op, **args)
        if i in self.forge and reply is not None:
            reply = self.forge[i](op, reply)
            return reply if fits(reply, ANSWERS.get(op, {})) else None
        return reply

    async def begin(self):
        async def save(config):
            self.config = config

        await self.create_key(save)


class ClusterTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.cluster = LocalCluster(folder.name)
        await self.cluster.begin()

    async def test_any_two_nodes_agree_and_one_is_not_enough(self):
        full = await self.cluster.evaluate(b"x")
        self.assertNotEqual(full, await self.cluster.evaluate(b"y"))
        for i in oprf.NODES:
            self.cluster.down = {i}
            self.assertEqual(full, await self.cluster.evaluate(b"x"))
        self.cluster.down = {1, 2}
        with self.assertRaises(Unavailable):
            await self.cluster.evaluate(b"x")

    async def test_node_restored_from_a_backup_just_works(self):
        before = await self.cluster.evaluate(b"x")
        self.cluster.restart()
        self.cluster.down = {1}
        self.assertEqual(before, await self.cluster.evaluate(b"x"))

    async def test_key_can_never_be_replaced(self):
        for node in self.cluster.nodes.values():
            with self.assertRaises(Refused):
                node.deal({})
            with self.assertRaises(Refused):
                node.finish({}, {})
            with self.assertRaises(Refused):
                node.commit({"group": "", "keys": {}})

    async def test_one_nodes_key_does_not_open_another(self):
        request = self.cluster.wires[1].encrypt(b"{}")
        with self.assertRaises(CryptoError):
            self.cluster.nodes[2].handle(request)

    async def test_malformed_answers_are_skipped(self):
        before = await self.cluster.evaluate(b"x")
        for bad in ({"result": "zz", "c": 1, "s": 1}, {"result": "", "c": 1.5, "s": 1}, {}, 7):
            self.cluster.forge = {1: lambda op, reply, bad=bad: bad}
            self.assertEqual(before, await self.cluster.evaluate(b"x"))
        self.assertIsNone(await self.cluster.call(1, "info"))

    async def test_lying_node_is_ignored(self):
        before = await self.cluster.evaluate(b"x")
        self.cluster.nodes[1].state["key"]["share"] += 1
        self.assertEqual(before, await self.cluster.evaluate(b"x"))
        self.cluster.down = {3}
        with self.assertRaises(Unavailable):
            await self.cluster.evaluate(b"x")

    async def test_node_limits_guessing(self):
        node = self.cluster.nodes[1]
        node.tokens, point = 1, oprf.hash_point(b"x").hex()
        node.evaluate(point)
        with self.assertRaises(Refused):
            node.evaluate(point)

    async def test_day_key_survives_one_node_and_is_destroyed_on_time(self):
        day = str(today())
        key = await self.cluster.day_key(day)
        self.cluster.day_keys.clear()
        self.cluster.down = {1}
        self.assertEqual(key, await self.cluster.day_key(day))
        self.cluster.down = set()
        for node in self.cluster.nodes.values():
            node.state["days"]["2000-01-01"] = node.state["days"][day]
            node.save()
        self.assertIsNone(await self.cluster.day_key("2000-01-01"))
        self.assertNotIn("2000-01-01", (self.folder / "node1.key").read_text())

    async def test_half_stored_day_key_is_not_overwritten_while_a_node_is_down(self):
        day = str(today())
        key = await self.cluster.day_key(day)
        self.cluster.day_keys.clear()
        del self.cluster.nodes[2].state["days"][day]
        self.cluster.down = {3}
        with self.assertRaises(Unavailable):
            await self.cluster.day_key(day)
        self.cluster.down = set()
        self.assertEqual(key, await self.cluster.day_key(day))

    async def test_wrong_day_share_does_not_destroy_the_day(self):
        day = str(today())
        key = await self.cluster.day_key(day)
        for liar in oprf.NODES:
            self.cluster.day_keys.clear()

            def lie(op, reply):
                return {"day": reply["day"] | {"share": 5}} if op == "get_day" else reply

            self.cluster.forge = {liar: lie}
            self.assertEqual(key, await self.cluster.day_key(day))

    async def test_node_that_was_away_gets_its_day_share(self):
        day = str(today())
        self.cluster.down = {3}
        key = await self.cluster.day_key(day)
        self.cluster.down = set()
        await self.cluster.maintain()
        self.cluster.day_keys.clear()
        self.cluster.down = {1}
        self.assertEqual(key, await self.cluster.day_key(day))

    async def test_outsiders_and_nonsense_are_turned_away(self):
        with self.assertRaises(Exception):
            self.cluster.nodes[1].handle(b"x" * 100)
        self.assertIsNone(await self.cluster.call(1, "save"))
        self.assertIsNone(await self.cluster.call(1, "evaluate", point="00" * 32))

    async def test_nodes_refuse_a_rewritten_chain(self):
        def block(height, prev, text):
            return chain.mine(height, prev, hashlib.sha256(text).digest(), 0)

        one = block(1, bytes(32), b"one")
        prev = hashlib.sha256(one).digest()
        two, forged = block(2, prev, b"two"), block(2, prev, b"forged")
        self.assertEqual(len((await self.cluster.witness(one, lambda after: []))[1]), 3)
        self.assertEqual(len((await self.cluster.witness(two, lambda after: []))[2]), 3)
        self.assertEqual(await self.cluster.witness(forged, lambda after: []), {})


class LedgerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name, "test.db")
        self.cluster = LocalCluster(folder.name)
        self.ledger = self.open()
        await self.ledger.verify()
        await self.ledger.change(add=[("blocks", ("AAAAAAAAAA", 1))])
        await self.ledger.change(add=[("blocks", ("BBBBBBBBBB", 1))])

    def open(self):
        ledger = Ledger(self.path, self.cluster, SECRET)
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

    async def test_change_that_reached_one_node_causes_no_trouble(self):
        self.cluster.down = {2, 3}
        with self.assertRaises(Unavailable):
            await self.ledger.change(add=[("blocks", ("XXXXXXXXXX", 1))])
        self.cluster.down = {1}
        await self.ledger.change(add=[("blocks", ("YYYYYYYYYY", 1))])
        self.cluster.down = set()
        await self.open().verify()
        self.cluster.down = {3}  # node 1 still remembers X, and is needed now
        await self.ledger.change(add=[("blocks", ("ZZZZZZZZZZ", 1))])
        self.cluster.down = set()
        await self.open().verify()

    async def test_one_lying_node_cannot_stop_the_bot(self):
        def lie(op, reply):
            if op != "info":
                return reply
            return reply | {"ledger": {"count": 2**62, "digest": "", "previous": ""}}

        self.cluster.forge = {3: lie}
        await self.open().verify()
        accepted = self.open()
        await accepted.verify(accept=True)
        await accepted.change(add=[("blocks", ("DDDDDDDDDD", 1))])
        self.assertLess(accepted.count, 10)

    async def test_nodes_cannot_guess_rows(self):
        self.assertNotEqual(
            row_point(b"a" * 32, "blocks", ("AAAAAAAAAA", 1)),
            row_point(b"b" * 32, "blocks", ("AAAAAAAAAA", 1)),
        )

    async def test_nothing_is_saved_without_two_nodes(self):
        self.cluster.down = {1, 2}
        with self.assertRaises(Unavailable):
            await self.ledger.change(add=[("blocks", ("DDDDDDDDDD", 1))])
        self.assertFalse(self.ledger.has("blocks", ("DDDDDDDDDD", 1)))
        self.assertEqual(self.ledger.count, 2)


if __name__ == "__main__":
    unittest.main()

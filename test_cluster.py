import hashlib
import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

import httpx

import chain
import oprf
from cluster import Cluster, Unavailable
from keynode import Node, Refused, today
from ledger import Ledger, Tampered

KEY = b"k" * 32


class LocalCluster(Cluster):
    """Three real nodes, without the network."""

    def __init__(self, folder):
        super().__init__(["", "", ""], KEY)
        self.folder, self.down = folder, set()
        self.restart()

    def restart(self):
        self.nodes = {i: Node(i, f"{self.folder}/node{i}.key", KEY) for i in oprf.NODES}

    async def post(self, i, body):
        if i in self.down:
            raise httpx.ConnectError("down")
        return self.nodes[i].handle(body)


async def save(config):
    pass


class ClusterTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.cluster = LocalCluster(folder.name)
        await self.cluster.new_epoch(save)

    async def test_any_two_nodes_agree_and_one_is_not_enough(self):
        full = await self.cluster.evaluate(b"x")
        self.assertNotEqual(full, await self.cluster.evaluate(b"y"))
        for i in oprf.NODES:
            self.cluster.down = {i}
            self.assertEqual(full, await self.cluster.evaluate(b"x"))
        self.cluster.down = {1, 2}
        with self.assertRaises(Unavailable):
            await self.cluster.evaluate(b"x")

    async def test_refresh_changes_shares_but_not_results(self):
        before = await self.cluster.evaluate(b"x")
        old = {i: n.state["shares"]["1"]["share"] for i, n in self.cluster.nodes.items()}
        await self.cluster.new_epoch(save)
        self.cluster.restart()  # shares were saved
        self.assertEqual(before, await self.cluster.evaluate(b"x"))
        new = {i: n.state["shares"]["2"]["share"] for i, n in self.cluster.nodes.items()}
        self.assertNotIn("1", self.cluster.nodes[1].state["shares"])
        self.assertTrue(all(old[i] != new[i] for i in oprf.NODES))
        # A share stolen yesterday does not combine with one stolen today.
        self.assertEqual(oprf.join(old), oprf.join(new))
        self.assertNotEqual(oprf.join(old), oprf.join({1: old[1], 2: new[2]}))

    async def test_refresh_that_stops_before_the_commit_is_finished_later(self):
        before = await self.cluster.evaluate(b"x")

        async def crash(config):
            self.saved = config
            raise KeyboardInterrupt

        for stopped_after_saving in (False, True):
            with self.assertRaises(KeyboardInterrupt):
                await self.cluster.new_epoch(crash)
            if stopped_after_saving:
                self.cluster.config = self.saved
            self.assertEqual(before, await self.cluster.evaluate(b"x"))
            await self.cluster.maintain(save)
        self.assertEqual({n.state["epoch"] for n in self.cluster.nodes.values()}, {2})

    async def test_node_restored_from_an_old_backup_rejoins(self):
        before = await self.cluster.evaluate(b"x")
        backup = (self.folder / "node3.key").read_bytes()
        self.cluster.down = {3}
        await self.cluster.new_epoch(save)  # works without node 3
        await self.cluster.new_epoch(save)
        (self.folder / "node3.key").write_bytes(backup)
        self.cluster.restart()
        self.cluster.down = {1}
        with self.assertRaises(Unavailable):
            await self.cluster.evaluate(b"x")
        self.cluster.down = set()
        await self.cluster.maintain(save)
        self.cluster.down = {1}
        self.assertEqual(before, await self.cluster.evaluate(b"x"))

    async def test_a_stranger_cannot_take_a_nodes_place(self):
        (self.folder / "node3.key").unlink()
        self.cluster.restart()
        await self.cluster.new_epoch(save)
        self.assertEqual(self.cluster.nodes[3].state["shares"], {})

    async def test_lying_node_is_ignored(self):
        before = await self.cluster.evaluate(b"x")
        self.cluster.nodes[1].state["shares"]["1"]["share"] += 1
        self.assertEqual(before, await self.cluster.evaluate(b"x"))
        self.cluster.down = {3}
        with self.assertRaises(Unavailable):
            await self.cluster.evaluate(b"x")

    async def test_node_limits_guessing(self):
        node = self.cluster.nodes[1]
        node.tokens, point = 1, oprf.hash_point(b"x").hex()
        node.evaluate(1, point)
        with self.assertRaises(Refused):
            node.evaluate(1, point)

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

    async def test_outsiders_and_nonsense_are_turned_away(self):
        with self.assertRaises(Exception):
            self.cluster.nodes[1].handle(b"x" * 100)
        self.assertIsNone(await self.cluster.call(1, "save"))
        self.assertIsNone(await self.cluster.call(1, "evaluate", epoch=1, point="00" * 32))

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
        ledger = Ledger(self.path, self.cluster)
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

    async def test_nothing_is_saved_without_two_nodes(self):
        self.cluster.down = {1, 2}
        with self.assertRaises(Unavailable):
            await self.ledger.change(add=[("blocks", ("DDDDDDDDDD", 1))])
        self.assertFalse(self.ledger.has("blocks", ("DDDDDDDDDD", 1)))
        self.assertEqual(json.loads(json.dumps(self.ledger.count)), 2)


if __name__ == "__main__":
    unittest.main()

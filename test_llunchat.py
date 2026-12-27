import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock
from unittest.mock import AsyncMock

import chain
import llunchat
from test_cluster import LocalCluster

OWNER, ANON, STRANGER = 111111111, 222222222, 333333333
PEPPER = b"p" * 32


def person(user):
    return NS(id=user, full_name=f"Name of {user}", username=None)


class BotTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name, "test.db")
        self.cluster = LocalCluster(folder.name)
        self.ledger = llunchat.Ledger(self.path, self.cluster)
        self.addCleanup(self.ledger.close)
        self.db = self.ledger.db
        self.bot = AsyncMock(username="llunchat_bot")
        self.data = {
            "ledger": self.ledger,
            "cluster": self.cluster,
            "pepper": PEPPER,
            "pending": {},
            "hashes": {},
            "explorer_url": "https://chain.example",
        }
        await llunchat.begin(self.data)
        self.next_id = 100

    def context(self, *args):
        return NS(bot=self.bot, bot_data=self.data, args=args)

    async def link(self, user):
        return await llunchat.get_link(self.data, user)

    async def start(self, user, *args):
        msg = AsyncMock()
        await llunchat.start(NS(message=msg, effective_user=NS(id=user)), self.context(*args))
        return msg.reply_text.call_args

    async def send(self, user, swipe=None, text="hello"):
        self.next_id += 1
        replied = swipe and NS(reply_markup=swipe.copy.call_args.kwargs["reply_markup"])
        msg = AsyncMock(
            message_id=self.next_id,
            reply_to_message=replied,
            text=text,
            caption=None,
            effective_attachment=None,
        )
        await llunchat.on_message(NS(message=msg, effective_user=NS(id=user)), self.context())
        return msg

    async def press(self, user, data):
        query = AsyncMock(data=data, from_user=person(user))
        await llunchat.on_button(NS(callback_query=query), self.context())
        return query

    async def first_message(self):
        await self.start(ANON, await self.link(OWNER))
        return await self.send(ANON)

    def buttons(self, call):
        rows = call.kwargs["reply_markup"].inline_keyboard
        return {b.callback_data.split(":")[0]: b.callback_data for row in rows for b in row}

    async def test_conversation_never_shows_ids(self):
        msg = await self.first_message()
        self.assertEqual(msg.copy.call_args.args[0], OWNER)
        await self.press(OWNER, self.buttons(msg.copy.call_args)["reply"])
        answer = await self.send(OWNER)
        self.assertEqual(answer.copy.call_args.args[0], ANON)
        self.assertEqual(
            answer.copy.call_args.kwargs["reply_parameters"].message_id, msg.message_id
        )
        shown = [await self.start(OWNER), msg.copy.call_args.kwargs, answer.copy.call_args.kwargs]
        for user in (OWNER, ANON):
            self.assertNotIn(str(user), str(shown))
        # Pending is one-shot: a stray message goes nowhere.
        (await self.send(OWNER)).copy.assert_not_called()

        await self.press(ANON, self.buttons(msg.reply_text.call_args)["more"])
        self.assertEqual((await self.send(ANON)).copy.call_args.args[0], OWNER)

    async def test_database_holds_no_ids_or_keys(self):
        msg = await self.first_message()
        await self.start(ANON)
        buttons = self.buttons(msg.copy.call_args)
        await self.press(OWNER, buttons["block"])
        raw = self.path.read_bytes()
        for user in (OWNER, ANON):
            self.assertNotIn(str(user).encode(), raw)
            self.assertNotIn(user.to_bytes(4, "big"), raw)
            self.assertNotIn((await self.link(user)).encode(), raw)
        self.assertNotIn(buttons["reply"].partition(":")[2].encode(), raw)

    async def test_id_is_permanent_per_pair_but_differs_between_owners(self):
        first = await llunchat.thread_id(self.data, OWNER, ANON)
        self.data["hashes"].clear()
        self.assertEqual(first, await llunchat.thread_id(self.data, OWNER, ANON))
        self.assertNotEqual(first, await llunchat.thread_id(self.data, STRANGER, ANON))

    async def test_pepper_is_created_once(self):
        path = str(self.path) + ".key"
        self.assertEqual(llunchat.load_pepper(path), llunchat.load_pepper(path))

    async def test_swipe_reply_beats_pending_chat(self):
        msg = await self.first_message()
        await self.start(OWNER, await self.link(STRANGER))
        reply = await self.send(OWNER, swipe=msg)
        self.assertEqual(reply.copy.call_args.args[0], ANON)

    async def test_reaction(self):
        msg = await self.first_message()
        await self.press(OWNER, self.buttons(msg.copy.call_args)["react1"])
        self.bot.set_message_reaction.assert_awaited_once_with(ANON, msg.message_id, "❤")

    async def test_block_survives_reopening_the_link(self):
        msg = await self.first_message()
        block = self.buttons(msg.copy.call_args)["block"]
        await self.press(OWNER, block)
        await self.start(ANON, await self.link(OWNER))
        (await self.send(ANON)).copy.assert_not_called()

        await self.press(OWNER, "un" + block)
        await self.start(ANON, await self.link(OWNER))
        (await self.send(ANON)).copy.assert_awaited_once()

    async def test_blocked_and_stopped_look_the_same(self):
        msg = await self.first_message()
        buttons = self.buttons(msg.copy.call_args)
        self.bot.set_message_reaction.side_effect = llunchat.Forbidden("stopped")
        stopped = await self.press(OWNER, buttons["react0"])
        await self.press(OWNER, buttons["block"])
        blocked = await self.press(OWNER, buttons["react0"])
        self.assertEqual(stopped.answer.call_args, blocked.answer.call_args)
        self.assertEqual(self.bot.set_message_reaction.await_count, 1)

    async def test_forged_and_expired_buttons_are_rejected(self):
        msg = await self.first_message()
        buttons = self.buttons(msg.copy.call_args)
        for data in [*buttons.values(), "reply:guess"]:
            query = await self.press(STRANGER, data)
            query.answer.assert_awaited_once_with("This button no longer works.")

        self.db.execute("UPDATE buttons SET day = '2000-01-01'")
        await self.start(ANON, await self.link(OWNER))
        await self.send(ANON)
        query = await self.press(OWNER, buttons["reply"])
        query.answer.assert_awaited_once_with("This button no longer works.")

    async def test_message_can_be_found_and_checked_on_the_chain(self):
        msg = await self.first_message()
        chain_buttons = [
            (OWNER, self.buttons(msg.copy.call_args)["chain"]),
            (ANON, self.buttons(msg.reply_text.call_args)["chain"]),
        ]
        early = await self.press(*chain_buttons[0])
        self.assertIn("Not in a block yet", early.answer.call_args.args[0])

        await llunchat.seal_block(self.data)
        urls = set()
        for user, button in chain_buttons:
            shown = (await self.press(user, button)).message.reply_text.call_args
            self.assertIn("Block #1 ", shown.args[0])
            self.assertIn("Signed by 3 of 3", shown.args[0])
            urls.add(shown.kwargs["reply_markup"].inline_keyboard[0][0].url)
        self.assertEqual(len(urls), 1)  # both sides see the same place
        leaf, salt, media = map(bytes.fromhex, urls.pop().partition("#")[2].split("."))
        self.assertEqual(leaf, chain.commit(salt, media, "hello"))
        self.assertNotEqual(leaf, chain.commit(salt, media, "hello!"))

        await self.send(ANON)
        await llunchat.seal_block(self.data)
        first, second = (
            chain.Header.unpack(h)
            for (h,) in self.db.execute("SELECT header FROM chain ORDER BY height")
        )
        self.assertEqual((first.height, second.height), (1, 2))
        self.assertEqual(self.db.execute("SELECT count(*) FROM pending").fetchone()[0], 0)

    async def test_undelivered_message_leaves_nothing_behind(self):
        await self.start(ANON, await self.link(OWNER))
        before = self.ledger.digest
        msg = AsyncMock(
            message_id=1, reply_to_message=None, text="x", caption=None, effective_attachment=None
        )
        msg.copy.side_effect = llunchat.Forbidden("stopped")
        await llunchat.on_message(NS(message=msg, effective_user=NS(id=ANON)), self.context())
        msg.reply_text.assert_awaited_once_with(llunchat.UNDELIVERED)
        self.assertEqual(self.ledger.digest, before)

    async def test_reveal_needs_both_sides(self):
        self.bot.get_chat.side_effect = person
        msg = await self.first_message()
        owner = self.buttons(msg.copy.call_args)["reveal"].partition(":")[2]
        await self.press(OWNER, f"reply:{owner}")
        answer = await self.send(OWNER)
        anon = self.buttons(answer.copy.call_args)["reveal"].partition(":")[2]

        await self.press(OWNER, f"reveal:{owner}")
        self.assertEqual(self.db.execute("SELECT count(*) FROM reveals").fetchone()[0], 0)
        await self.press(OWNER, f"yes:{owner}")
        await self.press(OWNER, f"unreveal:{owner}")
        alone = await self.press(ANON, f"yes:{anon}")
        self.assertIn("Noted", alone.edit_message_text.call_args.args[0])
        self.bot.send_message.assert_not_called()

        both = await self.press(OWNER, f"yes:{owner}")
        self.assertIn(f"Name of {ANON}", both.edit_message_text.call_args.args[0])
        self.assertEqual(self.bot.send_message.call_args.args[0], ANON)
        self.assertIn(f"Name of {OWNER}", self.bot.send_message.call_args.args[1])

    async def test_block_withdraws_consent_and_stops_reveals(self):
        msg = await self.first_message()
        key = self.buttons(msg.copy.call_args)["reveal"].partition(":")[2]
        await self.press(OWNER, f"yes:{key}")
        await self.press(OWNER, f"block:{key}")
        self.assertEqual(self.db.execute("SELECT count(*) FROM reveals").fetchone()[0], 0)
        blocked = await self.press(OWNER, f"yes:{key}")
        self.assertIn("Noted", blocked.edit_message_text.call_args.args[0])
        self.assertEqual(self.db.execute("SELECT count(*) FROM reveals").fetchone()[0], 0)

    async def test_buttons_die_with_their_day_key(self):
        msg = await self.first_message()
        for node in self.cluster.nodes.values():
            node.state["days"].clear()
        self.cluster.day_keys.clear()
        real, llunchat.today = llunchat.today, lambda: real() + llunchat.datetime.timedelta(days=2)
        self.addCleanup(setattr, llunchat, "today", real)
        with mock.patch("cluster.today", llunchat.today):
            query = await self.press(OWNER, self.buttons(msg.copy.call_args)["reply"])
        query.answer.assert_awaited_once_with("This button no longer works.")

    async def test_works_with_a_node_down(self):
        self.cluster.down.add(2)
        msg = await self.first_message()
        msg.copy.assert_awaited_once()
        await llunchat.seal_block(self.data)
        self.cluster.down.clear()
        await llunchat.seal_block(self.data)  # node 2 catches up on both blocks
        rows = self.db.execute("SELECT signatures FROM proofs ORDER BY height").fetchall()
        self.assertEqual([len(llunchat.json.loads(s)) for (s,) in rows], [3, 3])

    async def test_explorer_shows_only_the_chain(self):
        await self.first_message()
        await llunchat.seal_block(self.data)
        status, _, body = llunchat.explorer.answer(self.db, "/api/block/1")
        block = llunchat.json.loads(body)
        self.assertEqual(status, 200)
        self.assertEqual(len(block["leaves"]), 16)
        self.assertEqual(
            chain.merkle_root([bytes.fromhex(leaf) for leaf in block["leaves"]]).hex(), block["root"]
        )
        self.assertEqual(llunchat.explorer.answer(self.db, "/api/block/9")[0], 404)
        self.assertEqual(llunchat.explorer.answer(self.db, "/../llunchat.db")[0], 404)
        self.assertIsNone(re.search(rb"sealed|thread", body))


if __name__ == "__main__":
    unittest.main()

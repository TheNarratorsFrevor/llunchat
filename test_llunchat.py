import hashlib
import re
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock
from unittest.mock import AsyncMock

import chain
import llunchat
from test_node import LocalNode

OWNER, ANON, STRANGER = 111111111, 222222222, 333333333
CHANNEL = -1001234567890
PEPPER = b"p" * 32


def person(user):
    return NS(id=user, full_name=f"Name of {user}", username=None)


class BotTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name, "test.db")
        self.node = LocalNode(folder.name)
        self.ledger = llunchat.Ledger(self.path, self.node, PEPPER)
        self.addCleanup(self.ledger.close)
        self.db = self.ledger.db
        self.bot = AsyncMock(username="llunchat_bot")
        self.data = {
            "ledger": self.ledger,
            "node": self.node,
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

    async def test_swipe_on_an_expired_message_goes_to_nobody(self):
        msg = await self.first_message()
        self.db.execute("DELETE FROM buttons")
        await self.start(OWNER, await self.link(STRANGER))
        reply = await self.send(OWNER, swipe=msg)
        reply.copy.assert_not_called()
        self.assertIn("too old", reply.reply_text.call_args.args[0])

    async def color(self, user, reply_to=None):
        msg = AsyncMock(reply_to_message=reply_to)
        await llunchat.color(NS(message=msg, effective_user=NS(id=user)), self.context())
        return msg

    async def test_color_is_the_id(self):
        self.assertIn("different color", (await self.color(ANON)).reply_text.call_args.args[0])
        name = llunchat.tag(await llunchat.thread_id(self.data, OWNER, ANON))
        await self.start(ANON, await self.link(OWNER))
        shown = (await self.color(ANON)).reply_photo.call_args
        self.assertIn(f"you are {name}", shown.kwargs["caption"])
        png = shown.args[0]
        length = int.from_bytes(png[33:37], "big")  # after the signature and the header chunk
        pixels = zlib.decompress(png[41 : 41 + length])
        self.assertEqual(pixels, (b"\0" + bytes.fromhex(name[1:]) * 256) * 256)

        msg = await self.send(ANON)  # /color did not close the chat
        msg.copy.assert_awaited_once()
        delivered = NS(reply_markup=msg.copy.call_args.kwargs["reply_markup"])
        shown = (await self.color(OWNER, delivered)).reply_photo.call_args
        self.assertIn(f"They are {name}", shown.kwargs["caption"])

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

    def admins(self, *users):
        async def member(channel, user):
            if user in users:
                return NS(status="administrator", can_post_messages=True)
            return NS(status="left")

        self.bot.get_chat_member.side_effect = member

    async def channel(self, user, *args):
        msg = AsyncMock()
        await llunchat.channel_command(
            NS(message=msg, effective_user=NS(id=user)), self.context(*args)
        )
        return msg.reply_text.call_args.args[0]

    async def post(self, user, data, **content):
        fields = dict.fromkeys(
            "text caption photo video animation audio document voice".split()
        ) | {"entities": (), "caption_entities": ()}
        message = AsyncMock(**(fields | content))
        query = AsyncMock(data=data, from_user=NS(id=user), message=message)
        await llunchat.on_button(NS(callback_query=query), self.context())
        return query

    async def test_post_to_channel(self):
        self.bot.id = 999
        self.bot.get_chat.return_value = NS(id=CHANNEL, type="channel", title="Mine")
        msg = await self.first_message()
        button = self.buttons(msg.copy.call_args)["post"]
        label = f"Sent by {llunchat.tag(await llunchat.thread_id(self.data, OWNER, ANON))}"

        query = await self.post(OWNER, button, text="hi")
        self.assertIn("/channel", query.answer.call_args.args[0])

        self.admins(999)  # the bot is an admin there, this user is not
        self.assertIn("Can't use", await self.channel(OWNER, "@mine"))
        self.admins(999, OWNER)
        self.assertIn("Connected", await self.channel(OWNER, "@mine"))
        self.assertNotIn(CHANNEL.to_bytes(8, "big", signed=True), self.path.read_bytes())

        query = await self.post(OWNER, button, text="hi")
        self.assertEqual(self.bot.send_message.call_args.args, (CHANNEL, f"hi\n\n{label}"))
        keyboard = query.edit_message_reply_markup.call_args.args[0]
        self.assertNotIn("post", self.buttons(NS(kwargs={"reply_markup": keyboard})))

        await self.post(OWNER, button, text="👋", entities=("bold",))  # 👋 counts as two
        bold, quote, italic = self.bot.send_message.call_args.kwargs["entities"]
        self.assertEqual(bold, "bold")
        self.assertEqual((quote.type, quote.offset, quote.length), ("blockquote", 4, len(label)))
        self.assertEqual((italic.type, italic.offset, italic.length), ("italic", 4, 7))

        query = await self.post(OWNER, button, caption="look", photo=["photo"])
        self.assertEqual(query.message.copy.call_args.kwargs["caption"], f"look\n\n{label}")

        for content in ({"sticker": "s"}, {"text": "x" * 4096}):
            query = await self.post(OWNER, button, **content)
            query.message.copy.assert_awaited_once_with(CHANNEL)
            self.assertEqual(self.bot.send_message.call_args.args, (CHANNEL, label))

        self.bot.send_message.reset_mock()
        self.admins(999)  # no longer an admin
        query = await self.post(OWNER, button, text="hi")
        self.assertIn("Not posted", query.answer.call_args.args[0])
        self.admins(999, OWNER)
        await self.channel(OWNER, "off")
        await self.post(OWNER, button, text="hi")
        self.bot.send_message.assert_not_called()

    async def test_only_the_owner_can_post(self):
        msg = await self.first_message()
        await self.press(OWNER, self.buttons(msg.copy.call_args)["reply"])
        buttons = self.buttons((await self.send(OWNER)).copy.call_args)
        self.assertNotIn("post", buttons)
        await self.press(ANON, buttons["reply"].replace("reply", "post"))
        self.bot.send_message.assert_not_called()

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
            self.assertIn("Signed by the key node", shown.args[0])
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

    async def ask(self, user, key):
        """Open the reveal dialog. Returns its key."""
        query = await self.press(user, f"reveal:{key}")
        return self.buttons(query.message.reply_text.call_args)["yes"].partition(":")[2]

    def requests(self):
        return self.db.execute("SELECT count(*) FROM reveals").fetchone()[0]

    async def both_keys(self):
        msg = await self.first_message()
        owner = self.buttons(msg.copy.call_args)["reveal"].partition(":")[2]
        await self.press(OWNER, f"reply:{owner}")
        answer = await self.send(OWNER)
        return owner, self.buttons(answer.copy.call_args)["reveal"].partition(":")[2]

    async def test_reveal_needs_both_sides(self):
        self.bot.get_chat.side_effect = person
        owner, anon = await self.both_keys()
        owner_dialog, anon_dialog = await self.ask(OWNER, owner), await self.ask(ANON, anon)
        self.assertEqual(self.requests(), 0)
        await self.press(OWNER, f"yes:{owner_dialog}")
        await self.press(OWNER, f"unreveal:{owner_dialog}")
        alone = await self.press(ANON, f"yes:{anon_dialog}")
        self.assertIn("Noted", alone.edit_message_text.call_args.args[0])
        self.bot.send_message.assert_not_called()

        both = await self.press(OWNER, f"yes:{owner_dialog}")
        self.assertIn(f"Name of {ANON}", both.message.reply_text.call_args.args[0])
        self.assertEqual(self.bot.send_message.call_args.args[0], ANON)
        self.assertIn(f"Name of {OWNER}", self.bot.send_message.call_args.args[1])
        self.assertEqual(self.requests(), 0)

        again = await self.press(OWNER, f"yes:{owner_dialog}")  # a double tap
        again.edit_message_text.assert_not_called()
        self.assertEqual(self.requests(), 0)

    async def test_reveal_request_expires_with_its_undo_button(self):
        self.bot.get_chat.side_effect = person
        owner, anon = await self.both_keys()
        await self.press(ANON, f"yes:{await self.ask(ANON, anon)}")
        row = self.db.execute("SELECT * FROM reveals").fetchone()
        old = (*row[:2], "2000-01-01")
        await self.ledger.change(add=[("reveals", old)], remove=[("reveals", row)])
        await self.press(OWNER, f"yes:{await self.ask(OWNER, owner)}")
        self.bot.send_message.assert_not_called()
        await llunchat.housekeeping(self.data)
        self.assertFalse(self.ledger.has("reveals", old))

    async def test_block_withdraws_consent_and_stops_reveals(self):
        owner, _ = await self.both_keys()
        dialog = await self.ask(OWNER, owner)
        await self.press(OWNER, f"yes:{dialog}")
        self.assertEqual(self.requests(), 1)
        await self.press(OWNER, f"block:{owner}")
        self.assertEqual(self.requests(), 0)
        blocked = await self.press(OWNER, f"yes:{dialog}")
        self.assertIn("Noted", blocked.edit_message_text.call_args.args[0])
        self.assertEqual(self.requests(), 0)

    async def test_upgrade_changes_nothing_for_existing_people(self):
        def before(*parts):
            raw = ":".join(map(str, parts)).encode()
            return hashlib.scrypt(raw, salt=PEPPER, n=2**17, r=8, p=1, maxmem=2**28, dklen=16)

        link = llunchat.link_key(before("link", OWNER))
        thread = before("thread", OWNER, ANON)[:5].hex().upper()
        old = llunchat.OLD_ROUTE.pack(OWNER, ANON, 7, thread.encode(), True)

        def seal(key, raw):
            return llunchat.cipher(key).encrypt(llunchat.NONCE, raw, None)

        rows = [
            ("links", (llunchat.row_id(link), seal(link, llunchat.LINK.pack(OWNER)))),
            ("routes", (llunchat.row_id("button"), seal("button", old), str(llunchat.today()))),
            ("channels", llunchat.channel_row(before("channel", OWNER).hex(), CHANNEL)),
            ("blocks", (thread, 1)),
        ]
        await self.ledger.change(add=rows)
        self.assertEqual(await self.link(OWNER), link)
        self.assertEqual(await llunchat.thread_id(self.data, OWNER, ANON), thread)
        self.assertEqual(await llunchat.get_channel(self.data, OWNER), CHANNEL)
        (await self.first_message()).copy.assert_not_called()  # still blocked
        await self.press(OWNER, "unblock:button")
        query = await self.press(OWNER, "chain:button")
        self.assertIn("before the chain", query.answer.call_args.args[0])
        await self.press(OWNER, "reply:button")
        self.assertEqual((await self.send(OWNER)).copy.call_args.args[0], ANON)
        stranger = await self.press(STRANGER, "reply:button")
        stranger.answer.assert_awaited_once_with("This button no longer works.")

        # People who are new get a link that the key file alone can't work out.
        self.assertNotEqual(await self.link(STRANGER), llunchat.link_key(before("link", STRANGER)))

    async def test_restored_backup_keeps_ids_and_signatures(self):
        await self.first_message()
        await llunchat.seal_block(self.data)
        thread = await llunchat.thread_id(self.data, OWNER, ANON)
        backup = self.path.read_bytes()
        for _ in range(3):
            await self.send(ANON)
            await llunchat.seal_block(self.data)
        self.path.write_bytes(backup)

        data = self.data | {"hashes": {}}
        data["ledger"] = llunchat.Ledger(self.path, self.node, PEPPER)
        self.addCleanup(data["ledger"].close)
        with self.assertRaises(llunchat.Tampered):
            await llunchat.begin(data)
        await llunchat.begin(data, accept=True)
        self.assertEqual(thread, await llunchat.thread_id(data, OWNER, ANON))
        await llunchat.seal_block(data)
        height, signature = data["ledger"].db.execute(
            "SELECT height, signature FROM proofs ORDER BY height DESC LIMIT 1"
        ).fetchone()
        self.assertEqual(height, 5)
        self.assertTrue(signature)

    async def test_lost_signature_is_collected_later(self):
        await llunchat.seal_block(self.data)
        self.db.execute("DELETE FROM proofs")  # stopped before saving them
        await llunchat.seal_block(self.data)
        rows = self.db.execute("SELECT height FROM proofs WHERE signature IS NOT NULL")
        self.assertEqual(rows.fetchall(), [(1,), (2,)])

    async def test_refusing_to_start_says_why(self):
        app = NS(bot_data={"ledger": None})
        with mock.patch("llunchat.begin", side_effect=llunchat.Tampered("edited")):
            with self.assertRaises(SystemExit):
                await llunchat.on_start(app)
        self.assertIn("edited", app.bot_data["stopped"])

    async def test_buttons_die_with_their_day_key(self):
        msg = await self.first_message()
        self.node.node.state["days"].clear()
        self.node.day_keys.clear()
        real, llunchat.today = llunchat.today, lambda: real() + llunchat.datetime.timedelta(days=2)
        self.addCleanup(setattr, llunchat, "today", real)
        with mock.patch("nodeclient.today", llunchat.today):
            query = await self.press(OWNER, self.buttons(msg.copy.call_args)["reply"])
        query.answer.assert_awaited_once_with("This button no longer works.")

    async def test_message_is_not_sent_while_the_node_is_down(self):
        await self.start(ANON, await self.link(OWNER))
        self.node.down = True
        with self.assertRaises(llunchat.Unavailable):
            await self.send(ANON)
        self.node.down = False
        (await self.send(ANON)).copy.assert_awaited_once()

    async def test_wiped_node_is_noticed(self):
        await self.first_message()
        self.node.path.unlink()
        self.node.restart()
        for accept in (False, True):
            with self.assertRaises(llunchat.Tampered):
                await llunchat.begin(self.data, accept)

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

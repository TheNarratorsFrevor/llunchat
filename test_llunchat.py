import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import llunchat

OWNER, ANON, STRANGER = 111111111, 222222222, 333333333
CHANNEL = -1001234567890
PEPPER = b"p" * 32


class BotTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name, "test.db")
        self.db = llunchat.open_db(self.path)
        self.addCleanup(self.db.close)
        self.bot = AsyncMock(username="llunchat_bot")
        self.data = {"db": self.db, "pepper": PEPPER, "pending": {}}
        self.next_id = 100

    def context(self, *args):
        return NS(bot=self.bot, bot_data=self.data, args=args)

    def link(self, user):
        return llunchat.get_link(self.db, PEPPER, user)

    async def start(self, user, *args):
        msg = AsyncMock()
        await llunchat.start(NS(message=msg, effective_user=NS(id=user)), self.context(*args))
        return msg.reply_text.call_args

    async def send(self, user, swipe=None):
        self.next_id += 1
        replied = swipe and NS(reply_markup=swipe.copy.call_args.kwargs["reply_markup"])
        msg = AsyncMock(message_id=self.next_id, reply_to_message=replied)
        await llunchat.on_message(NS(message=msg, effective_user=NS(id=user)), self.context())
        return msg

    async def press(self, user, data):
        query = AsyncMock(data=data, from_user=NS(id=user))
        await llunchat.on_button(NS(callback_query=query), self.context())
        return query

    async def first_message(self):
        await self.start(ANON, self.link(OWNER))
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
            self.assertNotIn(self.link(user).encode(), raw)
        self.assertNotIn(buttons["reply"].partition(":")[2].encode(), raw)

    async def test_id_is_permanent_per_pair_but_differs_between_owners(self):
        first = llunchat.thread_id(PEPPER, OWNER, ANON)
        llunchat.slow_hash.cache_clear()
        self.assertEqual(first, llunchat.thread_id(PEPPER, OWNER, ANON))
        self.assertNotEqual(first, llunchat.thread_id(PEPPER, STRANGER, ANON))

    async def test_pepper_is_created_once(self):
        path = str(self.path) + ".key"
        self.assertEqual(llunchat.load_pepper(path), llunchat.load_pepper(path))

    async def test_swipe_reply_beats_pending_chat(self):
        msg = await self.first_message()
        await self.start(OWNER, self.link(STRANGER))
        reply = await self.send(OWNER, swipe=msg)
        self.assertEqual(reply.copy.call_args.args[0], ANON)

    async def test_swipe_on_an_expired_message_goes_to_nobody(self):
        msg = await self.first_message()
        self.db.execute("DELETE FROM routes")
        await self.start(OWNER, self.link(STRANGER))
        reply = await self.send(OWNER, swipe=msg)
        reply.copy.assert_not_called()
        self.assertIn("too old", reply.reply_text.call_args.args[0])

    async def test_reaction(self):
        msg = await self.first_message()
        await self.press(OWNER, self.buttons(msg.copy.call_args)["react1"])
        self.bot.set_message_reaction.assert_awaited_once_with(ANON, msg.message_id, "❤")

    async def test_block_survives_reopening_the_link(self):
        msg = await self.first_message()
        block = self.buttons(msg.copy.call_args)["block"]
        await self.press(OWNER, block)
        await self.start(ANON, self.link(OWNER))
        (await self.send(ANON)).copy.assert_not_called()

        await self.press(OWNER, "un" + block)
        await self.start(ANON, self.link(OWNER))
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
        label = f"Sent by {llunchat.tag(llunchat.thread_id(PEPPER, OWNER, ANON))}"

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

        self.db.execute("UPDATE routes SET day = '2000-01-01'")
        await self.start(ANON, self.link(OWNER))
        await self.send(ANON)
        query = await self.press(OWNER, buttons["reply"])
        query.answer.assert_awaited_once_with("This button no longer works.")


if __name__ == "__main__":
    unittest.main()

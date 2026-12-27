"""llunchat: anonymous messages over Telegram."""

import base64
import functools
import hashlib
import logging
import os
import secrets
import sqlite3
import struct
import traceback
from typing import NamedTuple
from urllib.parse import quote

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from telegram import InlineKeyboardButton as Button
from telegram import InlineKeyboardMarkup, MessageEntity, ReplyParameters, Update
from telegram.constants import ChatMemberStatus, ChatType, MessageLimit
from telegram.error import BadRequest, Forbidden, TelegramError
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

log = logging.getLogger("llunchat")

# Must be emojis Telegram accepts as native reactions (❤ without a variation selector).
REACTIONS = ["👍", "❤", "🤣", "😢", "🔥"]

# Buttons keep working this long; after that nothing can reopen the route.
RETENTION_DAYS = 90

# No table holds a Telegram id or a list of users. `sealed` can only be opened with the key
# carried by a button or link, and the bot does not keep that key. A channel's key is worked out
# from its owner's Telegram id when they use it.
SCHEMA = """
PRAGMA secure_delete = ON;
CREATE TABLE IF NOT EXISTS links (id BLOB PRIMARY KEY, sealed BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS routes (id BLOB PRIMARY KEY, sealed BLOB NOT NULL, day TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS channels (id BLOB PRIMARY KEY, sealed BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS blocks (
    thread TEXT NOT NULL,
    by_owner INTEGER NOT NULL,
    PRIMARY KEY (thread, by_owner)
);
"""

Context = ContextTypes.DEFAULT_TYPE


class Route(NamedTuple):
    """Where a button leads, for the one user (`me`) allowed to press it."""

    me: int
    peer: int
    peer_msg: int  # 0 when there is no message to answer
    thread: str
    owner: bool  # is `me` the owner of the link this chat started from?


ROUTE = struct.Struct("!qqq10s?")
LINK = struct.Struct("!q")
CHANNEL = struct.Struct("!q")


def open_db(path):
    db = sqlite3.connect(path, isolation_level=None)
    db.executescript(SCHEMA)
    return db


def load_pepper(path):
    try:
        with open(path, "xb") as f:
            f.write(secrets.token_bytes(32))
    except FileExistsError:
        pass
    with open(path, "rb") as f:
        pepper = f.read()
    if len(pepper) != 32:
        raise SystemExit(f"{path} is damaged; restore it from a backup")
    return pepper


@functools.lru_cache(maxsize=1024)
def slow_hash(pepper, *parts):
    """Deliberately slow, so that trying every Telegram id is expensive even with the pepper."""
    data = ":".join(map(str, parts)).encode()
    return hashlib.scrypt(data, salt=pepper, n=2**17, r=8, p=1, maxmem=2**28, dklen=16)


def thread_id(pepper, owner_id, anon_id):
    """The permanent public #id: differs per link owner, so owners cannot compare notes."""
    return slow_hash(pepper, "thread", owner_id, anon_id)[:5].hex().upper()


def tag(thread):
    """Short enough to fit on a phone's button; blocks and routes use the full id."""
    return "#" + thread[:6]


def row_id(key):
    return hashlib.sha256(b"id:" + key.encode()).digest()


def cipher(key):
    return AESGCM(hashlib.sha256(b"seal:" + key.encode()).digest())


NONCE = bytes(12)  # safe to fix: every key only ever seals one value


def get_link(db, pepper, user_id):
    # Derived rather than looked up, so no user list is needed to show the same link again.
    key = base64.urlsafe_b64encode(slow_hash(pepper, "link", user_id)).decode().rstrip("=")
    db.execute(
        "INSERT OR IGNORE INTO links VALUES (?, ?)",
        (row_id(key), cipher(key).encrypt(NONCE, LINK.pack(user_id), None)),
    )
    return key


def open_link(db, key):
    row = db.execute("SELECT sealed FROM links WHERE id = ?", (row_id(key),)).fetchone()
    return row and LINK.unpack(cipher(key).decrypt(NONCE, row[0], None))[0]


def channel_key(pepper, user_id):
    return slow_hash(pepper, "channel", user_id).hex()


def set_channel(db, pepper, user_id, channel):
    """Remember where this user posts messages; None forgets it."""
    key = channel_key(pepper, user_id)
    db.execute("DELETE FROM channels WHERE id = ?", (row_id(key),))
    if channel is not None:
        nonce = secrets.token_bytes(12)  # random, because a user can change their channel
        sealed = nonce + cipher(key).encrypt(nonce, CHANNEL.pack(channel), None)
        db.execute("INSERT INTO channels VALUES (?, ?)", (row_id(key), sealed))


def get_channel(db, pepper, user_id):
    key = channel_key(pepper, user_id)
    row = db.execute("SELECT sealed FROM channels WHERE id = ?", (row_id(key),)).fetchone()
    return row and CHANNEL.unpack(cipher(key).decrypt(row[0][:12], row[0][12:], None))[0]


def save_route(db, key, route):
    db.execute("DELETE FROM routes WHERE day < date('now', ?)", (f"-{RETENTION_DAYS} days",))
    data = ROUTE.pack(*route._replace(thread=route.thread.encode()))
    db.execute(
        "INSERT INTO routes VALUES (?, ?, date('now'))",
        (row_id(key), cipher(key).encrypt(NONCE, data, None)),
    )


def open_route(db, key, user_id):
    row = db.execute("SELECT sealed FROM routes WHERE id = ?", (row_id(key),)).fetchone()
    if not row:
        return None
    route = Route(*ROUTE.unpack(cipher(key).decrypt(NONCE, row[0], None)))
    # Callback data can be forged, so check the button belongs to this user.
    return route._replace(thread=route.thread.decode()) if route.me == user_id else None


def is_blocked(db, thread):
    return db.execute("SELECT 1 FROM blocks WHERE thread = ?", (thread,)).fetchone() is not None


def message_keyboard(key, route, blocked=False, posted=False):
    if blocked:
        return InlineKeyboardMarkup(
            [[Button(f"✅ Unblock {tag(route.thread)}", callback_data=f"unblock:{key}")]]
        )
    # Only for the link's owner: the #id names the anonymous side, so it would mislabel a reply.
    post = [[Button("📢 Post to channel", callback_data=f"post:{key}")]]
    return InlineKeyboardMarkup(
        [
            [Button(f"↩️ Reply · {tag(route.thread)}", callback_data=f"reply:{key}")],
            [
                Button(emoji, callback_data=f"react{i}:{key}")
                for i, emoji in enumerate(REACTIONS)
            ],
            *(post if route.owner and not posted else []),
            [Button("🚫 Block", callback_data=f"block:{key}")],
        ]
    )


# One wording for every cause: a distinct "they stopped the bot" would let someone unmask a
# suspect by asking them to stop it and trying again.
UNDELIVERED = "Not delivered. The chat may be blocked, or they may have stopped the bot."

CANCEL = InlineKeyboardMarkup([[Button("✖️ Cancel", callback_data="cancel:")]])


async def start(update: Update, context: Context):
    data = context.bot_data
    db, pepper, pending = data["db"], data["pepper"], data["pending"]
    user_id = update.effective_user.id
    pending.pop(user_id, None)

    if context.args:
        owner_id = open_link(db, context.args[0])
        if not owner_id:
            await update.message.reply_text("This link is not valid. Send /start to get your own.")
        elif owner_id == user_id:
            await update.message.reply_text("That's your own link. Share it with others!")
        else:
            thread = thread_id(pepper, owner_id, user_id)
            pending[user_id] = Route(user_id, owner_id, 0, thread, owner=False)
            await update.message.reply_text(
                f"✍️ Send your anonymous message now.\n\nThey will only see you as {tag(thread)}, and"
                " may post your message to their channel under that name."
                "\n\nWant your own link? Send /start.",
                reply_markup=CANCEL,
            )
        return

    link = get_link(db, pepper, user_id)
    url = f"https://t.me/{context.bot.username}?start={link}"
    await update.message.reply_text(
        f"👋 Welcome to llunchat!\n\nShare your link to receive anonymous messages:\n{url}",
        reply_markup=InlineKeyboardMarkup(
            [[Button("🔗 Share", url=f"https://t.me/share/url?url={quote(url, safe='')}")]]
        ),
    )


CHANNEL_HELP = (
    "To post messages you receive to your channel:\n\n"
    "1. Add this bot to the channel as an admin that can post messages.\n"
    "2. Send /channel @yourchannel, or its id: /channel -1001234567890\n\n"
    "Then tap 📢 under a message. /channel off disconnects it."
)


async def can_post(bot, channel, user_id):
    member = await bot.get_chat_member(channel, user_id)
    return member.status == ChatMemberStatus.OWNER or (
        member.status == ChatMemberStatus.ADMINISTRATOR and bool(member.can_post_messages)
    )


async def channel_command(update: Update, context: Context):
    db, pepper = context.bot_data["db"], context.bot_data["pepper"]
    reply, user_id = update.message.reply_text, update.effective_user.id
    if not context.args:
        await reply(CHANNEL_HELP)
        return
    wanted = context.args[0]
    if wanted.lower() == "off":
        set_channel(db, pepper, user_id, None)
        await reply("Channel disconnected.")
        return
    try:
        chat = await context.bot.get_chat(wanted)
        # Without the check on the user, anyone could post to any channel this bot is in.
        allowed = (
            chat.type == ChatType.CHANNEL
            and await can_post(context.bot, chat.id, user_id)
            and await can_post(context.bot, chat.id, context.bot.id)
        )
    except (BadRequest, Forbidden):
        allowed = False
    if not allowed:
        await reply(
            "Can't use that channel. You and this bot must both be admins that can post there."
            f"\n\n{CHANNEL_HELP}"
        )
        return
    set_channel(db, pepper, user_id, chat.id)
    await reply(f"✅ Connected to {chat.title}. Tap 📢 under a message to post it there.")


def utf16_length(text):
    return len(text.encode("utf-16-le")) // 2  # how Telegram counts characters


def signature(label, offset=0):
    """Formatting for "Sent by #id": a quote, with the words in italics."""
    return [
        MessageEntity(MessageEntity.BLOCKQUOTE, offset, utf16_length(label)),
        MessageEntity(MessageEntity.ITALIC, offset, len("Sent by")),
    ]


async def post_to_channel(bot, channel, msg, label):
    """Post a delivered message with its #id, in one post where Telegram allows it."""
    body = msg.text or msg.caption
    before = f"{body}\n\n" if body else ""
    signed, signed_entities = before + label, signature(label, utf16_length(before))
    size = utf16_length(signed)
    if msg.text and size <= MessageLimit.MAX_TEXT_LENGTH:
        await bot.send_message(
            channel,
            signed,
            entities=[*msg.entities, *signed_entities],
            link_preview_options=msg.link_preview_options,
        )
    elif (
        msg.photo or msg.video or msg.animation or msg.audio or msg.document or msg.voice
    ) and size <= MessageLimit.CAPTION_LENGTH:
        await msg.copy(
            channel, caption=signed, caption_entities=[*msg.caption_entities, *signed_entities]
        )
    else:  # stickers and the like, or no room left
        post = await msg.copy(channel)
        await bot.send_message(
            channel,
            label,
            entities=signature(label),
            reply_parameters=ReplyParameters(post.message_id),
        )


async def on_post(query, context, route, key):
    db, pepper = context.bot_data["db"], context.bot_data["pepper"]
    channel = get_channel(db, pepper, route.me)
    if not channel:
        await query.answer("Connect a channel first: send /channel to see how.", show_alert=True)
        return
    if not query.message.is_accessible:
        await query.answer("This message is too old to post.", show_alert=True)
        return
    try:
        # Checked every time: they may have stopped being an admin.
        if not await can_post(context.bot, channel, route.me):
            raise Forbidden("not an admin")
        label = f"Sent by {tag(route.thread)}"
        await post_to_channel(context.bot, channel, query.message, label)
    except (BadRequest, Forbidden):
        await query.answer(
            "Not posted. You and this bot must both be admins that can post there.",
            show_alert=True,
        )
        return
    await query.answer("Posted")
    await query.edit_message_reply_markup(message_keyboard(key, route, posted=True))


def swiped_key(msg):
    """Swiping to reply works because our own message comes back with its buttons."""
    markup = msg.reply_to_message and msg.reply_to_message.reply_markup
    data = markup and markup.inline_keyboard[0][0].callback_data
    return data.partition(":")[2] if data else None


async def on_message(update: Update, context: Context):
    db, pending = context.bot_data["db"], context.bot_data["pending"]
    msg = update.message
    user_id = update.effective_user.id

    # Swiping to reply to a delivered message beats whatever chat was pending.
    key = swiped_key(msg)
    route = open_route(db, key, user_id) if key else pending.get(user_id)
    if key and not route:  # never fall back to someone else's chat
        await msg.reply_text("Not sent: that message is too old to reply to.")
        return
    if not route:
        await msg.reply_text("Not sent: open someone's link or tap Reply first. /start shows yours.")
        return
    if is_blocked(db, route.thread):
        pending.pop(user_id, None)
        await msg.reply_text(UNDELIVERED)
        return

    key = secrets.token_urlsafe(16)
    back = Route(route.peer, user_id, msg.message_id, route.thread, not route.owner)
    try:
        # A copy, unlike a forward, carries no trace of the original sender.
        await msg.copy(
            route.peer,
            reply_markup=message_keyboard(key, back),
            reply_parameters=ReplyParameters(route.peer_msg, allow_sending_without_reply=True)
            if route.peer_msg
            else None,
        )
    except Forbidden:
        pending.pop(user_id, None)
        await msg.reply_text(UNDELIVERED)
        return
    except BadRequest:
        await msg.reply_text("Not sent: this kind of message can't be delivered. Try another.")
        return
    save_route(db, key, back)
    pending.pop(user_id, None)

    more = secrets.token_urlsafe(16)
    save_route(db, more, route._replace(peer_msg=0))
    await msg.reply_text(
        f"✅ Sent · {tag(route.thread)}",
        reply_markup=InlineKeyboardMarkup(
            [[Button("✍️ Send another", callback_data=f"more:{more}")]]
        ),
    )


async def on_button(update: Update, context: Context):
    db, pending = context.bot_data["db"], context.bot_data["pending"]
    query = update.callback_query
    user_id = query.from_user.id
    action, _, key = query.data.partition(":")

    if action == "cancel":
        pending.pop(user_id, None)
        await query.answer("Cancelled")
        await query.edit_message_text("Cancelled.")
        return

    route = open_route(db, key, user_id)
    if not route:
        await query.answer("This button no longer works.")
    elif action == "unblock":
        db.execute(
            "DELETE FROM blocks WHERE thread = ? AND by_owner = ?", (route.thread, route.owner)
        )
        await query.answer("Unblocked")
        await query.edit_message_reply_markup(message_keyboard(key, route))
    elif action == "block":
        db.execute("INSERT OR IGNORE INTO blocks VALUES (?, ?)", (route.thread, route.owner))
        await query.answer("Blocked")
        await query.edit_message_reply_markup(message_keyboard(key, route, blocked=True))
    elif action == "post" and route.owner:
        await on_post(query, context, route, key)
    elif action in ("reply", "more"):
        pending[user_id] = route
        await query.answer()
        await query.message.reply_text(
            f"✍️ Send your message for {tag(route.thread)} now.", reply_markup=CANCEL
        )
    elif action.startswith("react"):
        emoji = REACTIONS[int(action.removeprefix("react"))]
        if is_blocked(db, route.thread):
            await query.answer(UNDELIVERED)
            return
        try:
            await context.bot.set_message_reaction(route.peer, route.peer_msg, emoji)
        except (BadRequest, Forbidden):
            await query.answer(UNDELIVERED)
        else:
            await query.answer(f"Reacted {emoji}")


async def on_error(update, context: Context):
    # Where it failed, but not the exception text, which can quote user data.
    where = "".join(traceback.format_tb(context.error.__traceback__))
    log.error("Update failed: %s\n%s", type(context.error).__name__, where)
    if isinstance(update, Update) and update.message:
        try:
            await update.message.reply_text("Something went wrong. Please try again.")
        except TelegramError:
            pass


def main():
    logging.basicConfig(level=logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO logs contain the bot token
    # On malformed updates this logger prints the whole update, sender included.
    logging.getLogger("telegram.ext.ExtBot").setLevel(logging.CRITICAL + 1)
    os.umask(0o077)  # database and key file: readable by this account only

    app = Application.builder().token(os.environ["BOT_TOKEN"]).build()
    path = os.environ.get("DB_PATH", "llunchat.db")
    app.bot_data["db"] = open_db(path)
    app.bot_data["pepper"] = load_pepper(path + ".key")
    # Who is about to write to whom stays in memory only; a restart just means tapping again.
    app.bot_data["pending"] = {}
    private = filters.UpdateType.MESSAGE & filters.ChatType.PRIVATE
    app.add_handler(CommandHandler("start", start, private))
    app.add_handler(CommandHandler("channel", channel_command, private))
    app.add_handler(
        MessageHandler(private & ~filters.COMMAND & ~filters.StatusUpdate.ALL, on_message)
    )
    app.add_handler(CallbackQueryHandler(on_button))
    app.add_error_handler(on_error)
    app.run_polling(allowed_updates=["message", "callback_query"])


if __name__ == "__main__":
    main()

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
from telegram import InlineKeyboardMarkup, ReplyParameters, Update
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
# carried by a button or link, and the bot does not keep that key.
SCHEMA = """
PRAGMA secure_delete = ON;
CREATE TABLE IF NOT EXISTS links (id BLOB PRIMARY KEY, sealed BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS routes (id BLOB PRIMARY KEY, sealed BLOB NOT NULL, day TEXT NOT NULL);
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


def message_keyboard(key, route, blocked=False):
    if blocked:
        return InlineKeyboardMarkup(
            [[Button(f"✅ Unblock {tag(route.thread)}", callback_data=f"unblock:{key}")]]
        )
    return InlineKeyboardMarkup(
        [
            [Button(f"↩️ Reply · {tag(route.thread)}", callback_data=f"reply:{key}")],
            [
                Button(emoji, callback_data=f"react{i}:{key}")
                for i, emoji in enumerate(REACTIONS)
            ],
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
                f"✍️ Send your anonymous message now.\n\nThey will only see you as {tag(thread)}."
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


def swiped_route(db, msg, user_id):
    """Swiping to reply works because our own message comes back with its buttons."""
    markup = msg.reply_to_message and msg.reply_to_message.reply_markup
    data = markup and markup.inline_keyboard[0][0].callback_data
    return open_route(db, data.partition(":")[2], user_id) if data else None


async def on_message(update: Update, context: Context):
    db, pending = context.bot_data["db"], context.bot_data["pending"]
    msg = update.message
    user_id = update.effective_user.id

    # Swiping to reply to a delivered message beats whatever chat was pending.
    route = swiped_route(db, msg, user_id) or pending.get(user_id)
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
    app.add_handler(
        MessageHandler(private & ~filters.COMMAND & ~filters.StatusUpdate.ALL, on_message)
    )
    app.add_handler(CallbackQueryHandler(on_button))
    app.add_error_handler(on_error)
    app.run_polling(allowed_updates=["message", "callback_query"])


if __name__ == "__main__":
    main()

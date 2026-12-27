"""llunchat: anonymous messages over Telegram."""

import asyncio
import base64
import datetime
import hashlib
import json
import logging
import os
import secrets
import struct
import sys
import time
import traceback
from typing import NamedTuple
from urllib.parse import quote

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from telegram import InlineKeyboardButton as Button
from telegram import InlineKeyboardMarkup, ReplyParameters, Update
from telegram.constants import ParseMode
from telegram.error import BadRequest, Forbidden, TelegramError
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)
from telegram.helpers import mention_html

import chain
import explorer
from cluster import Cluster, Unavailable
from keynode import RETENTION_DAYS, today  # buttons stop working after RETENTION_DAYS
from ledger import Ledger, Tampered

log = logging.getLogger("llunchat")

# Must be emojis Telegram accepts as native reactions (❤ without a variation selector).
REACTIONS = ["👍", "❤", "🤣", "😢", "🔥"]

Context = ContextTypes.DEFAULT_TYPE


class Route(NamedTuple):
    """Where a button leads, for the one user (`me`) allowed to press it."""

    me: int
    peer: int
    peer_msg: int  # 0 when there is no message to answer
    thread: str
    owner: bool  # is `me` the owner of the link this chat started from?
    # The message's place on the chain: its fingerprint, what went into it besides the text, and
    # the first block it can be in.
    leaf: bytes = bytes(32)
    salt: bytes = bytes(32)
    media: bytes = bytes(32)
    height: int = 0


ROUTE = struct.Struct("!qqq10s?32s32s32sq")
LINK = struct.Struct("!q")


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


async def slow_hash(data, *parts):
    """Slow, and needs two key nodes: the pepper alone is useless for testing a suspect."""
    cache = data["hashes"]
    if parts not in cache:
        raw = ":".join(map(str, parts)).encode()
        shared = await data["cluster"].evaluate(raw)
        if len(cache) >= 1024:
            del cache[next(iter(cache))]
        cache[parts] = await asyncio.to_thread(
            hashlib.scrypt,
            raw + shared,
            salt=data["pepper"],
            n=2**17,
            r=8,
            p=1,
            maxmem=2**28,
            dklen=16,
        )
    return cache[parts]


async def thread_id(data, owner_id, anon_id):
    """The permanent public #id: differs per link owner, so owners cannot compare notes."""
    return (await slow_hash(data, "thread", owner_id, anon_id))[:5].hex().upper()


def tag(thread):
    """Short enough to fit on a phone's button; blocks and routes use the full id."""
    return "#" + thread[:6]


def row_id(key):
    return hashlib.sha256(b"id:" + key.encode()).digest()


def cipher(key, day_key=b""):
    return AESGCM(hashlib.sha256(b"seal:" + key.encode() + day_key).digest())


NONCE = bytes(12)  # safe to fix: every key only ever seals one value


async def get_link(data, user_id):
    # Derived rather than looked up, so no user list is needed to show the same link again.
    key = base64.urlsafe_b64encode(await slow_hash(data, "link", user_id)).decode().rstrip("=")
    row = (row_id(key), cipher(key).encrypt(NONCE, LINK.pack(user_id), None))
    await data["ledger"].change(add=[("links", row)])
    return key


def open_link(db, key):
    row = db.execute("SELECT sealed FROM links WHERE id = ?", (row_id(key),)).fetchone()
    return row and LINK.unpack(cipher(key).decrypt(NONCE, row[0], None))[0]


async def seal_route(data, key, route):
    """A database row for a button."""
    day = str(today())
    raw = ROUTE.pack(*route._replace(thread=route.thread.encode()))
    sealed = cipher(key, await data["cluster"].day_key(day)).encrypt(NONCE, raw, None)
    return "buttons", (row_id(key), sealed, day)


async def open_route(data, key, user_id):
    row = data["ledger"].db.execute(
        "SELECT sealed, day FROM buttons WHERE id = ?", (row_id(key),)
    ).fetchone()
    if not row or row[1] < oldest_day():
        return None
    day_key = await data["cluster"].day_key(row[1])
    if not day_key:
        return None
    route = Route(*ROUTE.unpack(cipher(key, day_key).decrypt(NONCE, row[0], None)))
    # Callback data can be forged, so check the button belongs to this user.
    return route._replace(thread=route.thread.decode()) if route.me == user_id else None


def oldest_day():
    return str(today() - datetime.timedelta(days=RETENTION_DAYS))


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
            [
                Button("🚫 Block", callback_data=f"block:{key}"),
                Button("⛓ Chain", callback_data=f"chain:{key}"),
                Button("🎭 Reveal", callback_data=f"reveal:{key}"),
            ],
        ]
    )


# One wording for every cause: a distinct "they stopped the bot" would let someone unmask a
# suspect by asking them to stop it and trying again.
UNDELIVERED = "Not delivered. The chat may be blocked, or they may have stopped the bot."

CANCEL = InlineKeyboardMarkup([[Button("✖️ Cancel", callback_data="cancel:")]])


async def start(update: Update, context: Context):
    data = context.bot_data
    db, pending = data["ledger"].db, data["pending"]
    user_id = update.effective_user.id
    pending.pop(user_id, None)

    if context.args:
        owner_id = open_link(db, context.args[0])
        if not owner_id:
            await update.message.reply_text("This link is not valid. Send /start to get your own.")
        elif owner_id == user_id:
            await update.message.reply_text("That's your own link. Share it with others!")
        else:
            thread = await thread_id(data, owner_id, user_id)
            pending[user_id] = Route(user_id, owner_id, 0, thread, owner=False)
            await update.message.reply_text(
                f"✍️ Send your anonymous message now.\n\nThey will only see you as {tag(thread)}."
                "\n\nWant your own link? Send /start.",
                reply_markup=CANCEL,
            )
        return

    link = await get_link(data, user_id)
    url = f"https://t.me/{context.bot.username}?start={link}"
    await update.message.reply_text(
        f"👋 Welcome to llunchat!\n\nShare your link to receive anonymous messages:\n{url}",
        reply_markup=InlineKeyboardMarkup(
            [[Button("🔗 Share", url=f"https://t.me/share/url?url={quote(url, safe='')}")]]
        ),
    )


PRIVACY = """🔒 What this bot keeps, and what you have to trust

Not stored: your name, your Telegram id, a list of users, or any message.

Stored, but sealed: where each button leads. The key is split between your button and three key nodes, and is destroyed after 90 days.

Public: a fingerprint of each message on the chain, mixed with decoys. Tap ⛓ to find yours and check that nothing was altered.

What we can't prove: the bot has to read a message to deliver it, so you are trusting that it runs the published code. Telegram can see everything too. Don't send anything here that would put you in danger."""


async def privacy(update: Update, context: Context):
    await update.message.reply_text(PRIVACY)


async def swiped_route(data, msg, user_id):
    """Swiping to reply works because our own message comes back with its buttons."""
    markup = msg.reply_to_message and msg.reply_to_message.reply_markup
    pressed = markup and markup.inline_keyboard[0][0].callback_data
    return await open_route(data, pressed.partition(":")[2], user_id) if pressed else None


def media_hash(msg):
    media = msg.effective_attachment
    if not media:
        return bytes(32)
    if isinstance(media, (list, tuple)):  # a photo in several sizes, largest last
        media = media[-1]
    return hashlib.sha256((getattr(media, "file_unique_id", None) or media.to_json()).encode()).digest()


def next_height(db):
    return db.execute("SELECT coalesce(max(height), 0) + 1 FROM chain").fetchone()[0]


async def on_message(update: Update, context: Context):
    data = context.bot_data
    ledger, pending = data["ledger"], data["pending"]
    msg = update.message
    user_id = update.effective_user.id

    # Swiping to reply to a delivered message beats whatever chat was pending.
    route = await swiped_route(data, msg, user_id) or pending.get(user_id)
    if not route:
        await msg.reply_text("Not sent: open someone's link or tap Reply first. /start shows yours.")
        return
    if is_blocked(ledger.db, route.thread):
        pending.pop(user_id, None)
        await msg.reply_text(UNDELIVERED)
        return

    key, more = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
    salt, media = secrets.token_bytes(32), media_hash(msg)
    place = {
        "leaf": chain.commit(salt, media, msg.text or msg.caption or ""),
        "salt": salt,
        "media": media,
        "height": next_height(ledger.db),
    }
    back = Route(route.peer, user_id, msg.message_id, route.thread, not route.owner, **place)
    rows = [
        await seal_route(data, key, back),
        await seal_route(data, more, route._replace(peer_msg=0, **place)),
        ("pending", (place["leaf"],)),
    ]
    # Saved before sending, so a delivered message always has working buttons.
    await ledger.change(add=rows)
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
        await ledger.change(remove=rows)
        pending.pop(user_id, None)
        await msg.reply_text(UNDELIVERED)
        return
    except BadRequest:
        await ledger.change(remove=rows)
        await msg.reply_text("Not sent: this kind of message can't be delivered. Try another.")
        return
    pending.pop(user_id, None)
    await msg.reply_text(
        f"✅ Sent · {tag(route.thread)}",
        reply_markup=InlineKeyboardMarkup(
            [
                [
                    Button("✍️ Send another", callback_data=f"more:{more}"),
                    Button("⛓ Chain", callback_data=f"chain:{more}"),
                ]
            ]
        ),
    )


async def show_place(data, query, route):
    db = data["ledger"].db
    found = db.execute(
        "SELECT height, header, leaves, signatures FROM chain LEFT JOIN proofs USING (height)"
        " WHERE height >= ? AND instr(leaves, ?) ORDER BY height LIMIT 1",
        (route.height, route.leaf),
    ).fetchone()
    if not found:
        minutes = int(chain.BLOCK_SECONDS - time.time() % chain.BLOCK_SECONDS) // 60 + 1
        await query.answer(
            f"⛏ Not in a block yet. The next one is due in about {minutes} min.", show_alert=True
        )
        return
    await query.answer()
    height, header, leaves, signatures = found
    position, size = leaves.index(route.leaf) // 32 + 1, len(leaves) // 32
    anchor = db.execute(
        "SELECT ots FROM proofs WHERE height >= ? AND ots IS NOT NULL ORDER BY height LIMIT 1",
        (height,),
    ).fetchone()
    bitcoin = anchor and chain.bitcoin_height(anchor[0])
    text = (
        f"⛓ Block #{height:,} · position {position} of {size}\n"
        f"<code>{hashlib.sha256(header).hexdigest()}</code>\n\n"
        f"⛏ Mined in {chain.Header.unpack(header).nonce + 1:,} tries\n"
        f"✍️ Signed by {len(json.loads(signatures or '{}'))} of 3 key nodes\n"
        + (f"₿ Locked in by Bitcoin block {bitcoin:,}" if bitcoin else "₿ Waiting for Bitcoin")
    )
    site = data.get("explorer_url")
    proof = f"{route.leaf.hex()}.{route.salt.hex()}.{route.media.hex()}"
    await query.message.reply_text(
        text,
        parse_mode=ParseMode.HTML,
        # The part after # stays in the browser.
        reply_markup=InlineKeyboardMarkup(
            [[Button("🔍 See it on the chain", url=f"{site}/block/{height}#{proof}")]]
        )
        if site
        else None,
    )


async def reveal(context, query, route, key):
    """Swap names, but only once both sides have asked for it."""
    ledger = context.bot_data["ledger"]
    asked = "🎭 Noted. You'll both see each other's name if they choose this too."
    undo = InlineKeyboardMarkup([[Button("↩️ Take it back", callback_data=f"unreveal:{key}")]])
    if is_blocked(ledger.db, route.thread):
        await query.edit_message_text(asked, reply_markup=undo)
        return
    mine, theirs = (("reveals", (route.thread, int(o))) for o in (route.owner, not route.owner))
    await ledger.change(add=[mine])
    if not ledger.has(*theirs):
        await query.edit_message_text(asked, reply_markup=undo)
        return
    me, peer = query.from_user, await context.bot.get_chat(route.peer)

    def introduce(person):
        name = mention_html(person.id, person.full_name or "No name")
        handle = f" (@{person.username})" if person.username else ""
        return f"🎭 You both chose to reveal. The other side of {tag(route.thread)} is {name}{handle}."

    try:
        await context.bot.send_message(route.peer, introduce(me), parse_mode=ParseMode.HTML)
    except (BadRequest, Forbidden):  # they can't be told, so don't tell this side either
        await query.edit_message_text(asked, reply_markup=undo)
        return
    await query.edit_message_text(introduce(peer), parse_mode=ParseMode.HTML)
    await ledger.change(remove=[mine, theirs])


async def on_button(update: Update, context: Context):
    data = context.bot_data
    ledger, pending = data["ledger"], data["pending"]
    query = update.callback_query
    user_id = query.from_user.id
    action, _, key = query.data.partition(":")

    if action == "cancel":
        pending.pop(user_id, None)
        await query.answer("Cancelled")
        await query.edit_message_text("Cancelled.")
        return

    route = await open_route(data, key, user_id)
    if not route:
        await query.answer("This button no longer works.")
    elif action == "unblock":
        await ledger.change(remove=[("blocks", (route.thread, int(route.owner)))])
        await query.answer("Unblocked")
        await query.edit_message_reply_markup(message_keyboard(key, route))
    elif action == "block":
        await ledger.change(
            add=[("blocks", (route.thread, int(route.owner)))],
            remove=[("reveals", (route.thread, side)) for side in (0, 1)],
        )
        await query.answer("Blocked")
        await query.edit_message_reply_markup(message_keyboard(key, route, blocked=True))
    elif action == "chain":
        await show_place(data, query, route)
    elif action == "reveal":
        await query.answer()
        await query.message.reply_text(
            f"🎭 Show {tag(route.thread)} your name and username?\n\nNothing happens unless they"
            " choose this too. Then you both see each other, and it can't be undone.",
            reply_markup=InlineKeyboardMarkup(
                [
                    [Button("🎭 Yes, if they do too", callback_data=f"yes:{key}")],
                    [Button("✖️ No", callback_data=f"unreveal:{key}")],
                ]
            ),
        )
    elif action == "yes":
        await query.answer()
        await reveal(context, query, route, key)
    elif action == "unreveal":
        await ledger.change(remove=[("reveals", (route.thread, int(route.owner)))])
        await query.answer()
        await query.edit_message_text("🎭 Your name stays hidden.")
    elif action in ("reply", "more"):
        pending[user_id] = route
        await query.answer()
        await query.message.reply_text(
            f"✍️ Send your message for {tag(route.thread)} now.", reply_markup=CANCEL
        )
    elif action.startswith("react"):
        emoji = REACTIONS[int(action.removeprefix("react"))]
        if is_blocked(ledger.db, route.thread):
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


async def seal_block(data):
    """Mine everything waiting into a block, then collect signatures and Bitcoin proofs."""
    ledger = data["ledger"]
    db = ledger.db
    waiting = [leaf for (leaf,) in db.execute("SELECT leaf FROM pending")]
    leaves = chain.pad(waiting)
    height = next_height(db)
    last = db.execute("SELECT header FROM chain WHERE height = ?", (height - 1,)).fetchone()
    prev = hashlib.sha256(last[0]).digest() if last else bytes(32)
    root = chain.merkle_root(leaves)
    header = await asyncio.to_thread(chain.mine, height, prev, root, int(time.time()))
    await ledger.change(
        add=[("chain", (height, header, b"".join(leaves)))],
        remove=[("pending", (leaf,)) for leaf in waiting],
    )

    def headers(after):
        rows = db.execute(
            "SELECT header FROM chain WHERE height > ? ORDER BY height LIMIT 500", (after,)
        )
        return [raw for (raw,) in rows]

    for signed, signatures in (await data["cluster"].witness(header, headers)).items():
        old = db.execute("SELECT signatures FROM proofs WHERE height = ?", (signed,)).fetchone()
        merged = json.dumps(json.loads(old and old[0] or "{}") | signatures)
        db.execute(
            "INSERT INTO proofs (height, signatures) VALUES (?, ?)"
            " ON CONFLICT (height) DO UPDATE SET signatures = excluded.signatures",
            (signed, merged),
        )


async def anchor_blocks(data):
    db = data["ledger"].db
    save = (
        "INSERT INTO proofs (height, ots) VALUES (?, ?)"
        " ON CONFLICT (height) DO UPDATE SET ots = excluded.ots"
    )
    height, header = db.execute(
        "SELECT height, header FROM chain ORDER BY height DESC LIMIT 1"
    ).fetchone()
    newest = db.execute("SELECT max(height) FROM proofs WHERE ots IS NOT NULL").fetchone()[0] or 0
    if newest == 0 or height - newest >= chain.ANCHOR_EVERY:
        if proof := await asyncio.to_thread(chain.anchor, header):
            db.execute(save, (height, proof))
    for height, proof in db.execute(
        "SELECT height, ots FROM proofs WHERE ots IS NOT NULL ORDER BY height DESC LIMIT 50"
    ).fetchall():
        if not chain.bitcoin_height(proof):
            db.execute(save, (height, await asyncio.to_thread(chain.upgrade, proof)))


async def save_config(data, config):
    ledger = data["ledger"]
    old = [("config", row) for row in ledger.db.execute("SELECT value FROM config")]
    await ledger.change(add=[("config", (json.dumps(config),))], remove=old)


async def housekeeping(data):
    ledger = data["ledger"]
    await ledger.audit()
    rows = ledger.db.execute("SELECT id, sealed, day FROM buttons WHERE day < ?", (oldest_day(),))
    await ledger.change(remove=[("buttons", row) for row in rows.fetchall()])
    await data["cluster"].maintain(lambda config: save_config(data, config))


async def forever(seconds, *jobs):
    while True:
        await asyncio.sleep(seconds - time.time() % seconds)
        for job, data in jobs:
            try:
                await job(data)
            except Tampered as e:
                log.critical("Refusing all changes: %s", e)
            except Exception as e:  # these run unattended, so one failure must not end them
                log.error("%s failed: %s", job.__name__, type(e).__name__)


async def begin(data, accept=False):
    """Check the database against the key nodes, creating the shared key on the first run."""
    ledger, cluster = data["ledger"], data["cluster"]
    await ledger.verify(accept)
    config = ledger.db.execute("SELECT value FROM config").fetchone()
    if config:
        cluster.config = json.loads(config[0])
    else:
        await cluster.new_epoch(lambda new: save_config(data, new))


async def on_start(app):
    data = app.bot_data
    for attempt in range(12):
        try:
            await begin(data, accept="--accept-database" in sys.argv)
            break
        except Unavailable:
            log.warning("Waiting for the key nodes")
            await asyncio.sleep(5)
        except Tampered as e:
            raise SystemExit(
                f"Not starting: {e}. If you restored a backup on purpose, start once with"
                " --accept-database."
            ) from None
    else:
        raise SystemExit("Not starting: the key nodes can't be reached.")
    data["tasks"] = [
        asyncio.create_task(
            forever(chain.BLOCK_SECONDS, (seal_block, data), (anchor_blocks, data))
        ),
        asyncio.create_task(forever(3600, (housekeeping, data))),
    ]


async def on_stop(app):
    for task in app.bot_data.get("tasks", []):
        task.cancel()


def main():
    logging.basicConfig(level=logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO logs contain the bot token
    # On malformed updates this logger prints the whole update, sender included.
    logging.getLogger("telegram.ext.ExtBot").setLevel(logging.CRITICAL + 1)
    os.umask(0o077)  # database and key file: readable by this account only

    app = Application.builder().token(os.environ["BOT_TOKEN"]).post_init(on_start).post_stop(on_stop).build()
    path = os.environ.get("DB_PATH", "llunchat.db")
    try:
        nodes, cluster_key = os.environ["KEY_NODES"].split(","), os.environ["CLUSTER_KEY"]
    except KeyError as e:
        raise SystemExit(f"Set {e.args[0]}; see the README") from None
    app.bot_data["cluster"] = Cluster(nodes, bytes.fromhex(cluster_key))
    app.bot_data["ledger"] = Ledger(path, app.bot_data["cluster"])
    app.bot_data["hashes"] = {}
    app.bot_data["explorer_url"] = os.environ.get("EXPLORER_URL", "").rstrip("/")
    explorer.serve(path, int(os.environ.get("EXPLORER_PORT", 8080)))
    app.bot_data["pepper"] = load_pepper(path + ".key")
    # Who is about to write to whom stays in memory only; a restart just means tapping again.
    app.bot_data["pending"] = {}
    private = filters.UpdateType.MESSAGE & filters.ChatType.PRIVATE
    app.add_handler(CommandHandler("start", start, private))
    app.add_handler(CommandHandler("privacy", privacy, private))
    app.add_handler(
        MessageHandler(private & ~filters.COMMAND & ~filters.StatusUpdate.ALL, on_message)
    )
    app.add_handler(CallbackQueryHandler(on_button))
    app.add_error_handler(on_error)
    app.run_polling(allowed_updates=["message", "callback_query"])


if __name__ == "__main__":
    main()

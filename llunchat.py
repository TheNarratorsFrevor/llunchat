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
import zlib
from typing import NamedTuple
from urllib.parse import quote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from telegram import InlineKeyboardButton as Button
from telegram import InlineKeyboardMarkup, MessageEntity, ReplyParameters, Update
from telegram.constants import ChatMemberStatus, ChatType, MessageLimit, ParseMode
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
from keynode import RETENTION_DAYS, today  # buttons stop working after RETENTION_DAYS
from ledger import Ledger, Tampered
from nodeclient import NodeClient, Unavailable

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
OLD_ROUTE = struct.Struct("!qqq10s?")  # before the chain
LINK = struct.Struct("!q")
CHANNEL = struct.Struct("!q")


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


async def scrypt(data, secret):
    return await asyncio.to_thread(
        hashlib.scrypt, secret, salt=data["pepper"], n=2**17, r=8, p=1, maxmem=2**28, dklen=16
    )


async def cached(data, name, compute):
    cache = data["hashes"]
    if name not in cache:
        result = await compute()
        if len(cache) >= 1024:
            del cache[next(iter(cache))]
        cache[name] = result
    return cache[name]


async def slow_hash(data, *parts):
    """Slow, and needs the key node: the pepper alone is useless for testing a suspect."""

    async def compute():
        raw = ":".join(map(str, parts)).encode()
        return await scrypt(data, raw + await data["node"].evaluate(raw))

    return await cached(data, parts, compute)


async def old_hash(data, *parts):
    """What slow_hash was before the key node. Still used for people who had a link back then."""
    raw = ":".join(map(str, parts)).encode()
    return await cached(data, ("old", *parts), lambda: scrypt(data, raw))


def link_key(hashed):
    return base64.urlsafe_b64encode(hashed).decode().rstrip("=")


async def hash_for(data, owner_id):
    """Links made before the key node stay the same, and so do the #ids that go with them."""
    old_link = row_id(link_key(await old_hash(data, "link", owner_id)))
    db = data["ledger"].db
    if db.execute("SELECT 1 FROM links WHERE id = ?", (old_link,)).fetchone():
        return old_hash
    return slow_hash


async def thread_id(data, owner_id, anon_id):
    """The permanent public #id: differs per link owner, so owners cannot compare notes."""
    hashed = await (await hash_for(data, owner_id))(data, "thread", owner_id, anon_id)
    return hashed[:5].hex().upper()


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
    key = link_key(await (await hash_for(data, user_id))(data, "link", user_id))
    row = (row_id(key), cipher(key).encrypt(NONCE, LINK.pack(user_id), None))
    await data["ledger"].change(add=[("links", row)])
    return key


def open_link(db, key):
    row = db.execute("SELECT sealed FROM links WHERE id = ?", (row_id(key),)).fetchone()
    return row and LINK.unpack(cipher(key).decrypt(NONCE, row[0], None))[0]


def channel_row(key, channel):
    nonce = secrets.token_bytes(12)  # random, because a user can change their channel
    return row_id(key), nonce + cipher(key).encrypt(nonce, CHANNEL.pack(channel), None)


def find_channel(db, key):
    return db.execute("SELECT id, sealed FROM channels WHERE id = ?", (row_id(key),)).fetchone()


async def channel_keys(data, user_id):
    """The current key, then the one used before the key node existed."""
    return [(await h(data, "channel", user_id)).hex() for h in (slow_hash, old_hash)]


async def set_channel(data, user_id, channel):
    """Remember where this user posts messages; None forgets it."""
    keys = await channel_keys(data, user_id)
    rows = [find_channel(data["ledger"].db, key) for key in keys]
    await data["ledger"].change(
        add=[] if channel is None else [("channels", channel_row(keys[0], channel))],
        remove=[("channels", row) for row in rows if row],
    )


async def get_channel(data, user_id):
    for key in await channel_keys(data, user_id):
        if row := find_channel(data["ledger"].db, key):
            return CHANNEL.unpack(cipher(key).decrypt(row[1][:12], row[1][12:], None))[0]
    return None


async def seal_route(data, key, route):
    """A database row for a button."""
    day = str(today())
    raw = ROUTE.pack(*route._replace(thread=route.thread.encode()))
    sealed = cipher(key, await data["node"].day_key(day)).encrypt(NONCE, raw, None)
    return "buttons", (row_id(key), sealed, day)


async def open_route(data, key, user_id):
    route = await unseal_route(data, key)
    # Callback data can be forged, so check the button belongs to this user.
    return route._replace(thread=route.thread.decode()) if route and route.me == user_id else None


async def unseal_route(data, key):
    db = data["ledger"].db
    row = db.execute("SELECT sealed, day FROM buttons WHERE id = ?", (row_id(key),)).fetchone()
    if not row:
        # shortcut: buttons from before the key node; delete this and `routes` after 90 days
        row = db.execute("SELECT sealed, day FROM routes WHERE id = ?", (row_id(key),)).fetchone()
        if not row or row[1] < oldest_day():
            return None
        return Route(*OLD_ROUTE.unpack(cipher(key).decrypt(NONCE, row[0], None)))
    if row[1] < oldest_day():
        return None
    day_key = await data["node"].day_key(row[1])
    if not day_key:
        return None
    try:
        raw = cipher(key, day_key).decrypt(NONCE, row[0], None)
    except InvalidTag:  # the key node was restored from a backup and made a new key for that day
        return None
    return Route(*ROUTE.unpack(raw))


def oldest_day():
    return str(today() - datetime.timedelta(days=RETENTION_DAYS))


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
                f"✍️ Send your anonymous message now.\n\nThey will only see you as {tag(thread)}, and"
                " may post your message to their channel under that name."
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

Never stored: your messages, your name, or a list of who uses the bot.

If you made a link: your Telegram id is stored, sealed with the link itself. Someone with both your link and a copy of the database could read it. This does not expire.

Where each button leads: sealed, with half of the key in your button and half in a separate key node, which destroys its half after 90 days.

Your channel, if you connect one: sealed with a key that takes your Telegram id and the key node to work out.

Blocks and unanswered reveal requests: stored under the #id, not a name.

Public: a fingerprint of each message on the chain, mixed with decoys. Tap ⛓ to find yours and check that its text was not altered. Attachments can't be checked there. Anyone can see roughly how busy the bot is.

The key node sees when something is saved, but not who or what.

Whoever receives your message can read it, copy it and post it to their channel.

What we can't prove: the bot has to read a message to deliver it, so you are trusting that it runs the published code. Telegram can see everything too. Don't send anything here that would put you in danger."""


async def privacy(update: Update, context: Context):
    await update.message.reply_text(PRIVACY)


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
    data = context.bot_data
    reply, user_id = update.message.reply_text, update.effective_user.id
    if not context.args:
        await reply(CHANNEL_HELP)
        return
    wanted = context.args[0]
    if wanted.lower() == "off":
        await set_channel(data, user_id, None)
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
    await set_channel(data, user_id, chat.id)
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
    channel = await get_channel(context.bot_data, route.me)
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


def media_hash(msg):
    media = msg.effective_attachment
    if not media:
        return bytes(32)
    if isinstance(media, (list, tuple)):  # a photo in several sizes, largest last
        media = media[-1]
    name = getattr(media, "file_unique_id", None) or media.to_json()
    return hashlib.sha256(name.encode()).digest()


def chain_end(data):
    """(height, hash) of the block that the next one follows."""
    last = data["ledger"].db.execute(
        "SELECT height, header FROM chain ORDER BY height DESC LIMIT 1"
    ).fetchone()
    end = (last[0], hashlib.sha256(last[1]).digest()) if last else (0, bytes(32))
    # After restoring a backup, carry on from the last block that the key node signed.
    resume = data["node"].config.get("resume")
    if resume and resume["height"] > end[0]:
        return resume["height"], bytes.fromhex(resume["hash"])
    return end


def swatch(rgb, size=256):
    """A PNG filled with one color."""

    def chunk(kind, body):
        checksum = zlib.crc32(kind + body)
        return struct.pack("!I", len(body)) + kind + body + struct.pack("!I", checksum)

    header = struct.pack("!IIBBBBB", size, size, 8, 2, 0, 0, 0)  # 8 bits each of red, green, blue
    pixels = zlib.compress((b"\0" + rgb * size) * size)
    return (
        b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", pixels) + chunk(b"IEND", b"")
    )


async def color(update: Update, context: Context):
    """The six digits of an #id are also a color."""
    data, msg, user_id = context.bot_data, update.message, update.effective_user.id
    key = swiped_key(msg)
    route = await open_route(data, key, user_id) if key else data["pending"].get(user_id)
    if not route:
        await msg.reply_text(
            "🎨 You're a different color to everyone you write to. Open someone's link and send"
            " /color, or swipe to reply to one of your chats here with /color."
        )
        return
    name = tag(route.thread)
    await msg.reply_photo(
        swatch(bytes.fromhex(name[1:])),
        caption=f"🎨 They are {name}." if route.owner else f"🎨 To them, you are {name}.",
    )


async def on_message(update: Update, context: Context):
    data = context.bot_data
    ledger, pending = data["ledger"], data["pending"]
    msg = update.message
    user_id = update.effective_user.id

    # Swiping to reply to a delivered message beats whatever chat was pending.
    key = swiped_key(msg)
    route = await open_route(data, key, user_id) if key else pending.get(user_id)
    if key and not route:  # never fall back to someone else's chat
        await msg.reply_text("Not sent: that message is too old to reply to.")
        return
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
        "height": chain_end(data)[0] + 1,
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
    if route.leaf == bytes(32):
        await query.answer("This message is from before the chain existed.", show_alert=True)
        return
    db = data["ledger"].db
    found = db.execute(
        "SELECT height, header, leaves, signature FROM chain LEFT JOIN proofs USING (height)"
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
    height, header, leaves, signature = found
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
        + ("✍️ Signed by the key node\n" if signature else "✍️ Not signed yet\n")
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


def reveal_requests(db, thread, by_owner=None):
    rows = db.execute("SELECT thread, by_owner, day FROM reveals WHERE thread = ?", (thread,))
    return [("reveals", row) for row in rows if by_owner is None or row[1] == by_owner]


async def ask_reveal(data, query, route):
    # Its own key, so that a finished dialog can be switched off without the message's buttons.
    dialog = secrets.token_urlsafe(16)
    await data["ledger"].change(add=[await seal_route(data, dialog, route)])
    await query.message.reply_text(
        f"🎭 Show {tag(route.thread)} your name and username?\n\nNothing happens unless they"
        " choose this too. Then you both see each other, and it can't be undone.",
        reply_markup=InlineKeyboardMarkup(
            [
                [Button("🎭 Yes, if they do too", callback_data=f"yes:{dialog}")],
                [Button("✖️ No", callback_data=f"unreveal:{dialog}")],
            ]
        ),
    )


async def reveal(context, query, route, dialog):
    """Swap names, but only once both sides have asked for it."""
    ledger = context.bot_data["ledger"]

    async def wait():
        # Also shown when blocked or undeliverable, which must not be noticeable.
        await query.edit_message_text(
            "🎭 Noted. You'll both see each other's name if they choose this too.",
            reply_markup=InlineKeyboardMarkup(
                [[Button("↩️ Take it back", callback_data=f"unreveal:{dialog}")]]
            ),
        )

    if is_blocked(ledger.db, route.thread):
        await wait()
        return
    row = ledger.db.execute(
        "SELECT id, sealed, day FROM buttons WHERE id = ?", (row_id(dialog),)
    ).fetchone()
    await ledger.change(add=[("reveals", (route.thread, int(route.owner), row[2]))])
    theirs = reveal_requests(ledger.db, route.thread, int(not route.owner))
    if not any(day >= oldest_day() for _, (_, _, day) in theirs):
        await wait()
        return

    def introduce(person):
        name = mention_html(person.id, person.full_name or "No name")
        handle = f" (@{person.username})" if person.username else ""
        return f"🎭 You both chose to reveal. The other side of {tag(route.thread)} is {name}{handle}."

    try:
        peer = await context.bot.get_chat(route.peer)
        await context.bot.send_message(
            route.peer, introduce(query.from_user), parse_mode=ParseMode.HTML
        )
    except (BadRequest, Forbidden):  # they can't be told, so don't tell this side either
        await wait()
        return
    await query.message.reply_text(introduce(peer), parse_mode=ParseMode.HTML)
    await ledger.change(remove=[("buttons", row), *reveal_requests(ledger.db, route.thread)])
    await query.edit_message_text("🎭 Done: you both chose to reveal.")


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
            remove=reveal_requests(ledger.db, route.thread),
        )
        await query.answer("Blocked")
        await query.edit_message_reply_markup(message_keyboard(key, route, blocked=True))
    elif action == "chain":
        await show_place(data, query, route)
    elif action == "reveal":
        await query.answer()
        await ask_reveal(data, query, route)
    elif action == "yes":
        await query.answer()
        await reveal(context, query, route, key)
    elif action == "unreveal":
        await ledger.change(
            remove=reveal_requests(ledger.db, route.thread, int(route.owner))
        )
        await query.answer()
        await query.edit_message_text(
            "🎭 You have no open request to reveal. A name already shown can't be taken back."
        )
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


async def collect_signatures(data, header):
    db = data["ledger"].db

    def headers(after):
        rows = db.execute(
            "SELECT header FROM chain WHERE height > ? ORDER BY height LIMIT 500", (after,)
        )
        return [raw for (raw,) in rows]

    for height, signature in (await data["node"].witness(header, headers)).items():
        db.execute(
            "INSERT INTO proofs (height, signature) VALUES (?, ?)"
            " ON CONFLICT (height) DO UPDATE SET signature = excluded.signature",
            (height, signature),
        )


async def seal_block(data):
    """Mine everything waiting into a block and have the key node sign it."""
    ledger = data["ledger"]
    db = ledger.db
    last = db.execute(
        "SELECT header, signature FROM chain LEFT JOIN proofs USING (height)"
        " ORDER BY height DESC LIMIT 1"
    ).fetchone()
    if last and not last[1]:
        await collect_signatures(data, last[0])  # the node can't go back once the next is signed
    waiting = [leaf for (leaf,) in db.execute("SELECT leaf FROM pending")]
    leaves = chain.pad(waiting)
    height, prev = chain_end(data)
    header = await asyncio.to_thread(
        chain.mine, height + 1, prev, chain.merkle_root(leaves), int(time.time())
    )
    await ledger.change(
        add=[("chain", (height + 1, header, b"".join(leaves)))],
        remove=[("pending", (leaf,)) for leaf in waiting],
    )
    await collect_signatures(data, header)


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
    data["node"].config = config


async def housekeeping(data):
    ledger = data["ledger"]
    await ledger.audit()
    db, oldest = ledger.db, (oldest_day(),)
    buttons = db.execute("SELECT id, sealed, day FROM buttons WHERE day < ?", oldest).fetchall()
    routes = db.execute("SELECT id, sealed, day FROM routes WHERE day < ?", oldest).fetchall()
    reveals = db.execute("SELECT thread, by_owner, day FROM reveals WHERE day < ?", oldest)
    await ledger.change(
        remove=[("buttons", row) for row in buttons]
        + [("routes", row) for row in routes]
        + [("reveals", row) for row in reveals]
    )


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
    """Check that the database and the key node belong together."""
    ledger, node = data["ledger"], data["node"]
    await ledger.verify(accept)
    info = await node.call("info")
    row = ledger.db.execute("SELECT value FROM config").fetchone()
    if not row:
        await save_config(data, {"public": info["public"], "sign": info["sign"]})
        return
    node.config = json.loads(row[0])
    if node.config["public"] != info["public"]:
        raise Tampered("the key node has a different key and must be restored from its backup")
    signed = info["block"]
    if accept and signed and signed["height"] > chain_end(data)[0]:
        await save_config(data, node.config | {"resume": signed})


async def on_start(app):
    data = app.bot_data
    for _ in range(12):
        try:
            await begin(data, accept="--accept-database" in sys.argv)
            break
        except Unavailable:
            log.warning("Waiting for the key node")
            await asyncio.sleep(5)
        except Tampered as e:
            data["stopped"] = (
                f"Not starting: {e}. If you just restored a backup, start once with"
                " --accept-database."
            )
            break
    else:
        data["stopped"] = "Not starting: the key node can't be reached."
    if "stopped" in data:
        raise SystemExit  # run_polling swallows this, so main() reports the reason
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

    app = (
        Application.builder()
        .token(os.environ["BOT_TOKEN"])
        .post_init(on_start)
        .post_stop(on_stop)
        .build()
    )
    path = os.environ.get("DB_PATH", "llunchat.db")
    try:
        url, node_key = os.environ["KEY_NODE"], os.environ["NODE_KEY"]
    except KeyError as e:
        raise SystemExit(f"Set {e.args[0]}; see the README") from None
    app.bot_data["node"] = NodeClient(url, bytes.fromhex(node_key))
    app.bot_data["pepper"] = load_pepper(path + ".key")
    app.bot_data["ledger"] = Ledger(path, app.bot_data["node"], app.bot_data["pepper"])
    app.bot_data["hashes"] = {}
    app.bot_data["explorer_url"] = os.environ.get("EXPLORER_URL", "").rstrip("/")
    explorer.serve(path, int(os.environ.get("EXPLORER_PORT", 8080)))
    # Who is about to write to whom stays in memory only; a restart just means tapping again.
    app.bot_data["pending"] = {}
    private = filters.UpdateType.MESSAGE & filters.ChatType.PRIVATE
    app.add_handler(CommandHandler("start", start, private))
    app.add_handler(CommandHandler("privacy", privacy, private))
    app.add_handler(CommandHandler("color", color, private))
    app.add_handler(CommandHandler("channel", channel_command, private))
    app.add_handler(
        MessageHandler(private & ~filters.COMMAND & ~filters.StatusUpdate.ALL, on_message)
    )
    app.add_handler(CallbackQueryHandler(on_button))
    app.add_error_handler(on_error)
    app.run_polling(allowed_updates=["message", "callback_query"])
    if reason := app.bot_data.get("stopped"):
        raise SystemExit(reason)


if __name__ == "__main__":
    main()

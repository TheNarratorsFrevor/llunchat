# llunchat

Telegram bot for anonymous messages. `/start` gives you a link; anyone who opens it can
message you, and you only see a permanent random-looking id such as `#3FA91C`. Reply,
react or block with the buttons under each message.

To share messages, add the bot to your channel as an admin that can post, then send it
`/channel @yourchannel` (or the channel's id). **Post to channel** then posts a message with its
`#id`, so readers can tell which messages come from the same person. `/channel off` disconnects it.

The six digits of an `#id` are also a color. `/color` shows it for the chat you have open, or for the
message you reply to.

Every message also gets a place on a small public chain, and both people can choose to reveal
themselves to each other. `/privacy` tells users what they have to trust.

## How it works

| File | What it does |
|---|---|
| `llunchat.py` | The bot. |
| `keynode.py`, `oprf.py` | The key node and its curve maths. It holds the secrets that a copy of the database must not contain. |
| `nodeclient.py` | How the bot talks to the key node. The bot can't send while the node is down. |
| `ledger.py` | The database. The key node records a fingerprint of it before every change. |
| `chain.py` | A block of message fingerprints and decoys every 10 minutes, mined for show, signed by the key node, and anchored in Bitcoin about hourly through [OpenTimestamps](https://opentimestamps.org). |
| `explorer.py`, `explorer.html` | The public page for the chain. The message check runs in the browser. |

None of this has been audited.

## Run

Get a token from [@BotFather](https://t.me/BotFather), then:

```sh
echo "BOT_TOKEN=123:abc" > .env
echo "NODE_KEY=$(openssl rand -hex 32)" >> .env
docker compose up --build
```

The chain is then at http://localhost:8080. Set `BLOCK_SECONDS=30` to see blocks sooner.

The key node is the same image, started with `python keynode.py`. It protects you from someone who
gets the bot's disk or a backup, so give it its own storage, on another machine if you can.

| Setting | For | Meaning |
|---|---|---|
| `BOT_TOKEN` | bot | From BotFather. |
| `KEY_NODE` | bot | The key node's URL. |
| `NODE_KEY` | both | Shared secret; traffic between the two is encrypted with it. |
| `EXPLORER_URL` | bot | Public https address of the explorer. Without it, no link is shown. |
| `DB_PATH`, `EXPLORER_PORT`, `BLOCK_SECONDS` | bot | Optional. |
| `NODE_PATH`, `PORT` | key node | Optional; the port is 9000. |

## Backups

- **Database** (`llunchat.db`): safe to copy to a place you don't fully trust. It holds no messages
  or names, and what it does hold is sealed. After restoring one, start the bot once with
  `python llunchat.py --accept-database`; otherwise it refuses to run on an old copy. Blocks mined
  since the backup leave a gap in the chain.
- **`llunchat.db.key`**: keep it apart from the database. Losing it changes every link and `#id`.
- **The key node's `node.key`**: back it up after the first start, apart from the database. Losing it
  changes every link and `#id` for good. An old backup still brings those back, but buttons made
  since then stop working, and the bot needs one start with `--accept-database`. A backup also keeps
  that day's 90-day keys alive, so store it safely.

## Upgrading from a version without a key node

Existing links, `#ids`, blocks, channels and buttons stay the same. People who already had a link
keep the older kind, which the key node does not protect: `llunchat.db.key` and a guess are enough to
test who is behind their `#ids`. Keep that file safe.

## Test

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest
```

## CI

Woodpecker runs the tests on pull requests and on pushes to `main`. Each push to `main` then
publishes `git.nulliche.dev/narrator/llunchat` as `1.0.<pipeline number>`, `1.0` and `latest`,
using the secrets `forgejo_reg_username` and `forgejo_reg_password`.

## Privacy

What this code does:

- It stores no message text, names or user list. Where a button leads is encrypted with a key split
  between the button and the key node, which destroys its part after 90 days.
- A link's owner is stored encrypted with the link itself, and a channel with a key made from its
  owner's Telegram id, the key file and the key node.
- `#ids` need the key node (except for links older than it) and a slow hash (scrypt), and are different for each link owner. The node
  limits how fast anyone can ask, and never learns what was asked.
- If the database is edited, or replaced by an old copy, the bot refuses to use it.

What it cannot do:

- Telegram tells the bot who sent every message. Whoever runs the bot could change the code to
  record it, and nobody outside can check which code is running.
- The chain proves that a text has not changed since the bot recorded it. It does not prove that the
  bot recorded it honestly, and it does not cover attachments.
- Tampering is noticed, not prevented, and undoing only the very last change can go unnoticed.
  Someone who takes over the running bot can make changes that look legitimate.
- Whoever has the bot's keys and can reach the key node can test whether a *specific* suspect is behind
  an `#id`.
- Whoever has a link and a copy of the database can read who owns that link.
- Anyone can see roughly how busy the bot is, from the size of the blocks.
- Whoever has the bot token may be able to read past chats back from Telegram.
- Telegram itself sees everything; bot chats are not end-to-end encrypted.

## License

[MIT](LICENSE)

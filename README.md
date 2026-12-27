# llunchat

Telegram bot for anonymous messages. `/start` gives you a link; anyone who opens it can
message you, and you only see a permanent random-looking id such as `#3FA91C`. Reply,
react or block with the buttons under each message.

To share messages, add the bot to your channel as an admin that can post, then send it
`/channel @yourchannel` (or the channel's id). **Post to channel** then posts a message with its
`#id`, so readers can tell which messages come from the same person. `/channel off` disconnects it.

Every message also gets a place on a small public chain, and both people can choose to reveal
themselves to each other. `/privacy` tells users what they have to trust.

## How it works

| File | What it does |
|---|---|
| `llunchat.py` | The bot. |
| `keynode.py`, `oprf.py` | A key node and its curve maths. `#ids` need two of the three nodes. |
| `cluster.py` | How the bot talks to the nodes. One can be down, except on the very first start. |
| `ledger.py` | The database. Two nodes record a fingerprint of it before every change. |
| `chain.py` | A block of message fingerprints and decoys every 10 minutes, mined for show, signed by the nodes, and anchored in Bitcoin about hourly through [OpenTimestamps](https://opentimestamps.org). |
| `explorer.py`, `explorer.html` | The public page for the chain. The message check runs in the browser. |

None of this has been audited.

## Run

Get a token from [@BotFather](https://t.me/BotFather). To try everything on one machine, make a
`.env` file with `BOT_TOKEN` and three different keys, then run `docker compose up --build`:

```sh
for i in 1 2 3; do echo "NODE_KEY_$i=$(openssl rand -hex 32)"; done >> .env
```

The chain is then at http://localhost:8080. Set `BLOCK_SECONDS=30` to see blocks sooner.

For real use, run the nodes on different machines, two of them ideally owned by other people.
Otherwise the split only protects against thieves, not against you. Each owner runs the same image
with `python keynode.py` and keeps `/data`.

| Setting | For | Meaning |
|---|---|---|
| `BOT_TOKEN` | bot | From BotFather. |
| `KEY_NODES` | bot | Three URLs, separated by commas, in node order. |
| `NODE_KEYS` | bot | The three nodes' keys, in the same order. |
| `EXPLORER_URL` | bot | Public https address of the explorer. Without it, no link is shown. |
| `DB_PATH`, `EXPLORER_PORT`, `BLOCK_SECONDS` | bot | Optional. |
| `NODE_INDEX`, `NODE_KEY` | node | 1, 2 or 3, and that node's own key. |
| `NODE_PATH`, `PORT` | node | Optional; the port is 9000. |

## Backups

- **Database** (`llunchat.db`): safe to copy to a place you don't fully trust. It holds no messages
  or names, and what it does hold is sealed. After restoring one, start the bot once with
  `python llunchat.py --accept-database`; otherwise it refuses to run on an old copy. Blocks mined
  since the backup leave a gap in the chain.
- **`llunchat.db.key`**: keep it apart from the database. Losing it changes every link and `#id`.
- **Each node's `node.key`**: one backup, made after the first start, is enough to restore a node.
  Losing two nodes without one changes every link and `#id` for good. A backup also keeps that day's
  90-day keys alive, so store it safely.

## Upgrading from a version without key nodes

Copy the database first; there is no way back. Everyone gets a new link and new `#ids`. Old links,
blocks and channels keep working, but buttons on old messages stop.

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
  between the button and the key nodes, and the nodes destroy their part after 90 days.
- A link's owner is stored encrypted with the link itself, and a channel with a key made from its
  owner's Telegram id, the key file and two nodes.
- `#ids` need two key nodes and a slow hash (scrypt), and are different for each link owner. Nodes
  limit how fast anyone can ask, and never learn what was asked.
- If the database is edited, or replaced by an old copy, the bot refuses to use it.

What it cannot do:

- Telegram tells the bot who sent every message. Whoever runs the bot could change the code to
  record it, and nobody outside can check which code is running.
- The chain proves that a text has not changed since the bot recorded it. It does not prove that the
  bot recorded it honestly, and it does not cover attachments.
- Tampering is noticed, not prevented, and undoing only the very last change can go unnoticed.
  Someone who takes over the running bot can make changes that look legitimate.
- Whoever has the bot's keys and can reach two nodes can test whether a *specific* suspect is behind
  an `#id`.
- Whoever has a link and a copy of the database can read who owns that link.
- Anyone can see roughly how busy the bot is, from the size of the blocks.
- Whoever has the bot token may be able to read past chats back from Telegram.
- Telegram itself sees everything; bot chats are not end-to-end encrypted.

## License

[MIT](LICENSE)

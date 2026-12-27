# llunchat

Telegram bot for anonymous messages. `/start` gives you a link; anyone who opens it can
message you, and you only see a permanent random-looking id such as `#3FA91C`. Reply,
react or block with the buttons under each message.

To share messages, add the bot to your channel as an admin that can post, then send it
`/channel @yourchannel` (or the channel's id). **Post to channel** then posts a message with its
`#id`, so readers can tell which messages come from the same person. `/channel off` disconnects it.

## Run

Get a token from [@BotFather](https://t.me/BotFather), then:

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
env BOT_TOKEN=123:abc .venv/bin/python llunchat.py
```

Or with Docker, keeping the token in a `.env` file (`BOT_TOKEN=123:abc`):

```sh
docker build -t llunchat .
docker run -d --name llunchat --restart unless-stopped --env-file .env -v llunchat:/data llunchat
```

Data is stored in `llunchat.db` (set `DB_PATH` to change it). The secret `llunchat.db.key` is
created next to it. Losing it changes every link and id; back it up apart from the database.
Opening a link needs about 128 MB of free memory for a moment.

## Test

```sh
.venv/bin/python -m unittest
```

## CI

Woodpecker runs the tests on pull requests and on pushes to `main`. Each push to `main` then
publishes `git.nulliche.dev/narrator/llunchat` as `1.0.<pipeline number>`, `1.0` and `latest`,
using the secrets `forgejo_reg_username` and `forgejo_reg_password`.

## Privacy

What this code does:

- It stores no Telegram ids, user list or message text. Routing data is encrypted with a key
  that exists only in the button or link, and is deleted after 90 days.
- Your channel's id is encrypted with a key made from your Telegram id and the key file.
- `#ids` are a slow keyed hash (scrypt), different for each link owner.

What it cannot do:

- Telegram tells the bot who sent every message. Whoever runs the bot could change the code to
  record it, and nobody outside can check which code is running.
- Whoever has the key file and a user's link can test whether a *specific* suspect is behind an
  `#id`. The slow hash only makes testing everyone expensive.
- Whoever has the bot token may be able to read past chats back from Telegram.
- Telegram itself sees everything; bot chats are not end-to-end encrypted.

## License

[MIT](LICENSE)

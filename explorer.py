"""A read-only web page for the chain. Message checks happen in the visitor's browser."""

import hashlib
import json
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import chain

PAGE = Path(__file__).with_name("explorer.html").read_text()
ROWS = 50


def describe(row):
    height, raw, leaves, signatures, ots = row
    header = chain.Header.unpack(raw)
    return {
        "height": height,
        "hash": hashlib.sha256(raw).hexdigest(),
        "prev": header.prev.hex(),
        "root": header.root.hex(),
        "time": header.time,
        "nonce": header.nonce,
        "header": raw.hex(),
        "leaves": [leaves[i : i + 32].hex() for i in range(0, len(leaves), 32)],
        "signatures": json.loads(signatures or "{}"),
        "bitcoin": chain.bitcoin_height(ots) if ots else None,
        "anchored": ots is not None,
    }


SELECT = "SELECT height, header, leaves, signatures, ots FROM chain LEFT JOIN proofs USING (height) "


def answer(db, path):
    """(status, content type, body) for a path."""
    if path == "/" or re.fullmatch(r"/block/\d{1,15}", path):
        return 200, "text/html; charset=utf-8", PAGE.encode()
    if path == "/api/blocks":
        rows = db.execute(SELECT + "ORDER BY height DESC LIMIT ?", (ROWS,))
        return 200, "application/json", json.dumps([describe(r) for r in rows]).encode()
    if match := re.fullmatch(r"/api/block/(\d{1,15})(\.header|\.header\.ots)?", path):
        height, kind = int(match[1]), match[2]
        row = db.execute(SELECT + "WHERE height = ?", (height,)).fetchone()
        if row and not kind:
            block = describe(row)
            # The first anchor at or after a block covers it too.
            cover = db.execute(
                "SELECT height, ots FROM proofs WHERE height >= ? AND ots IS NOT NULL"
                " ORDER BY height LIMIT 1",
                (height,),
            ).fetchone()
            block["cover"] = cover and {
                "height": cover[0],
                "bitcoin": chain.bitcoin_height(cover[1]),
            }
            return 200, "application/json", json.dumps(block).encode()
        if row and (body := row[1] if kind == ".header" else row[4]):
            return 200, "application/octet-stream", body
    return 404, "text/plain", b"Not found"


def serve(db_path, port):
    uri = Path(db_path).absolute().as_uri() + "?mode=ro"

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def do_GET(self):
            db = sqlite3.connect(uri, uri=True)
            try:
                status, kind, body = answer(db, self.path.partition("?")[0])
            finally:
                db.close()
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline';"
                " script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # no record of who looked at which block
            pass

    server = ThreadingHTTPServer(("", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server

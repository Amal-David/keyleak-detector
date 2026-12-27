"""A local, append-only experiment board. Post observations, never samples or credentials."""

import argparse
import json
import os
from pathlib import Path
import sqlite3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path("tmp/experiments/board.sqlite3"))
    commands = parser.add_subparsers(dest="command", required=True)
    post = commands.add_parser("post")
    post.add_argument("author")
    post.add_argument("channel")
    post.add_argument("message")
    read = commands.add_parser("read")
    read.add_argument("channel", nargs="?")
    read.add_argument("--after", type=int, default=0, help="Last message id already read")
    args = parser.parse_args()
    os.umask(0o077)
    args.db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(args.db, timeout=15) as db:
        db.row_factory = sqlite3.Row
        db.execute("""CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY, created_utc TEXT DEFAULT CURRENT_TIMESTAMP,
            author TEXT NOT NULL, channel TEXT NOT NULL, message TEXT NOT NULL
        )""")
        if args.command == "post":
            if not args.message.strip() or len(args.message) > 1600:
                parser.error("Messages must be nonempty and at most 1600 characters")
            row = db.execute("INSERT INTO posts (author,channel,message) VALUES (?,?,?)",
                             (args.author, args.channel, args.message))
            print(row.lastrowid)
        else:
            for row in db.execute("""SELECT * FROM posts WHERE id > ?
                                      AND (? IS NULL OR channel = ? OR channel = 'all') ORDER BY id""",
                                  (args.after, args.channel, args.channel)):
                print(json.dumps(dict(row)))


if __name__ == "__main__":
    main()

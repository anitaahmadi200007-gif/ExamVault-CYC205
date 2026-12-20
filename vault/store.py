"""One SQLite connection per request. Writers serialise policy checks and audit appends."""

import hmac
import sqlite3
import time
from pathlib import Path

from flask import current_app as app
from flask import g


def now():
    return int(app.config.get("CLOCK", time.time)())


def keys():
    return app.extensions["keys"]


def db():
    if "db" not in g:
        conn = sqlite3.connect(app.config["DB"], timeout=20)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=20000")
        g.db = conn
    return g.db


def close_db(_error):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def initialise():
    db().executescript(
        Path(__file__).with_name("schema.sql").read_text(encoding="utf8")
    )


def one(sql, *args):
    return db().execute(sql, args).fetchone()


def rows(sql, *args):
    return db().execute(sql, args).fetchall()


def begin():
    if not db().in_transaction:
        db().execute("BEGIN IMMEDIATE")


def log(action, detail="", level="info", actor=None):
    begin()
    last = one("SELECT mac FROM events ORDER BY id DESC LIMIT 1")
    prev = last["mac"] if last else "0" * 64
    if actor is None:
        actor = g.user["handle"] if g.get("user") else "system"
    record = (now(), actor, action, str(detail), level, prev)
    db().execute(
        "INSERT INTO events(created,actor,action,detail,level,previous,mac) VALUES(?,?,?,?,?,?,?)",
        (*record, keys().mac("events", *record)),
    )


def chain_status():
    prev = "0" * 64
    count = 0
    for row in db().execute("SELECT * FROM events ORDER BY id"):
        count += 1
        content = tuple(row)[1:-1]
        if (
            row["id"] != count
            or row["previous"] != prev
            or not hmac.compare_digest(keys().mac("events", *content), row["mac"])
        ):
            return False, row["id"]
        prev = row["mac"]
    return True, count

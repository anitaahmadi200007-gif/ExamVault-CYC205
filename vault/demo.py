"""Isolated teaching fixtures. These accounts are never created in the personal vault."""

import json
import secrets
from pathlib import Path

import pyotp

from .auth import create_account
from .crypto import private_write
from .papers import issue, save_paper
from .store import db, log, now, one

DEMO_USERS = [
    ("teacher", "Anita Ahmadi", "teacher"),
    ("controller", "Samira Noor", "controller"),
    ("invigilator", "Noor Ali", "invigilator"),
    ("reserve", "Sara Khan", "invigilator"),
    ("admin", "Ali Raza", "admin"),
]


def seed(directory):
    path = directory / "practice.json"
    if one("SELECT 1 FROM accounts"):
        return json.loads(path.read_text(encoding="utf8"))
    credentials = {}
    for handle, name, role in DEMO_USERS:
        pw = secrets.token_urlsafe(12)
        secret = pyotp.random_base32()
        credentials[handle] = {"password": pw, "secret": secret}
        create_account(
            handle,
            name,
            role,
            "CYC-205" if role in ("teacher", "invigilator") else "*",
            pw,
            secret,
        )
    teacher = one("SELECT * FROM accounts WHERE handle='teacher'")
    controller = one("SELECT * FROM accounts WHERE handle='controller'")
    target = one("SELECT * FROM accounts WHERE handle='invigilator'")
    log("Practice vault created", "Fictional records only")
    for name, title, offset in [
        ("B", "Network boundaries · Paper B", 7200),
        ("A", "Authentication · Paper A", None),
    ]:
        pdf = (
            Path(__file__).resolve().parent.parent
            / "samples"
            / ("Paper-" + name + ".pdf")
        )
        pid = save_paper(title, teacher, pdf.name, pdf.read_bytes())
        if offset:
            issue(pid, controller, target, now() + offset, now() + offset + 7200)
    private_write(path, json.dumps(credentials).encode())
    db().commit()
    return credentials

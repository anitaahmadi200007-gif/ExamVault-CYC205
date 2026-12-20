"""Invitation-only enrolment, password verification, TOTP and server-side revocation."""

import base64
import re
import secrets
from functools import wraps
from io import BytesIO

import pyotp
import qrcode
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import (
    Blueprint,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from qrcode.image.svg import SvgPathImage

from .crypto import sha
from .store import begin, db, keys, log, now, one, rows

bp = Blueprint("auth", __name__)
HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
FAKE = HASHER.hash(secrets.token_hex(32))
ROLES = {
    "teacher": "Teacher",
    "controller": "Exam controller",
    "invigilator": "Invigilator",
    "admin": "Administrator",
}
HANDLE = r"[a-z][a-z0-9._-]{2,29}"
COURSE = r"[A-Z]{2,6}-[0-9]{2,4}"
IDLE, MAX_AGE, LOCK, CHALLENGE = 900, 8 * 3600, 300, 180


def allowed(*roles):
    def decorator(fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            if not g.user:
                return redirect(url_for("auth.login"))
            if roles and g.user["role"] not in roles:
                log("Access denied", request.endpoint, "alert")
                abort(403)
            return fn(*args, **kwargs)

        return inner

    return decorator


def current_user():
    g.user = None
    if "sid" not in session:
        return
    token = sha(session["sid"].encode())
    s = one("SELECT * FROM sessions WHERE token=?", token)
    u = one("SELECT * FROM accounts WHERE id=? AND active=1", s["uid"]) if s else None
    if not u or now() - s["touched"] >= IDLE or now() - s["started"] >= MAX_AGE:
        session.clear()
        if s:
            db().execute("DELETE FROM sessions WHERE token=?", (token,))
            if u:
                log("Session expired", actor=u["handle"])
        flash("Session ended. Sign in again.", "warn")
        return
    g.user = u
    if now() - s["touched"] >= 30:
        db().execute("UPDATE sessions SET touched=? WHERE token=?", (now(), token))


def start_session(uid):
    session.clear()
    sid = secrets.token_urlsafe(32)
    session["sid"] = sid
    db().execute(
        "DELETE FROM sessions WHERE touched<=? OR started<=?",
        (now() - IDLE, now() - MAX_AGE),
    )
    db().execute(
        "INSERT INTO sessions VALUES(?,?,?,?)", (sha(sid.encode()), uid, now(), now())
    )


def create_account(handle, name, role, course, password, secret, step=-1):
    signing, verification = (
        keys().teacher_key(handle) if role == "teacher" else (None, None)
    )
    return (
        db()
        .execute(
            """INSERT INTO accounts(handle,name,role,course,credential,otp,last_step,signing,verification,created)
        VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                handle,
                name,
                role,
                course,
                HASHER.hash(password),
                keys().protect(secret.encode(), "otp:" + handle),
                step,
                signing,
                verification,
                now(),
            ),
        )
        .lastrowid
    )


def invite(handle, name, role, course):
    if (
        role not in ROLES
        or not re.fullmatch(HANDLE, handle)
        or not 2 <= len(name) <= 60
    ):
        raise ValueError("Enter a name and a valid username.")
    if role in ("admin", "controller"):
        course = "*"
    elif not re.fullmatch(COURSE, course):
        raise ValueError("Use a course code such as CYC-205.")
    if one("SELECT 1 FROM accounts WHERE handle=?", handle):
        raise ValueError("This username already has an account.")
    token = secrets.token_urlsafe(21)
    digest = sha(token.encode())
    enc = keys().protect(pyotp.random_base32().encode(), "invite:" + digest)
    db().execute(
        "INSERT OR REPLACE INTO invitations VALUES(?,?,?,?,?,?,?)",
        (digest, handle, name, role, course, now() + 86400, enc),
    )
    log("Invitation issued", f"{handle} · {role} · {course}")
    return token


def strong(password, handle):
    return (
        14 <= len(password) <= 128
        and len(set(password)) >= 7
        and handle.lower() not in password.lower()
        and not any(
            t in password.lower()
            for t in ["password", "12345678", "qwerty", "examvault"]
        )
    )


def verify_pass(u, value):
    try:
        return (
            HASHER.verify(u["credential"] if u else FAKE, value[:128])
            and len(value) <= 128
        )
    except (VerificationError, InvalidHashError):
        return False


def otp_step(secret, code, last=-1):
    if not re.fullmatch(r"\d{6}", code, re.ASCII):
        return None
    current = now() // 30
    for step in (current, current - 1, current + 1):
        if step > last and secrets.compare_digest(
            pyotp.TOTP(secret).at(step * 30), code
        ):
            return step
    return None


def limited(handle):
    hit = one("SELECT until FROM misses WHERE handle=?", handle)
    return bool(hit and hit["until"] > now())


def miss(handle, action):
    previous = one("SELECT * FROM misses WHERE handle=?", handle)
    if previous and now() - previous["since"] < 600 and not previous["until"]:
        total, since = previous["attempts"] + 1, previous["since"]
    else:
        total, since = 1, now()
    until = now() + LOCK if total >= 5 else 0
    db().execute(
        "INSERT OR REPLACE INTO misses VALUES (?,?,?,?)", (handle, total, since, until)
    )
    log(action, handle, "warn", actor="sign-in")
    if until:
        log("Five-minute lock", handle, "alert", actor="sign-in")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("web.home"))
    if request.method == "POST":
        handle = request.form.get("handle", "").strip().lower()
        if not re.fullmatch(HANDLE, handle):
            handle = "invalid"
        begin()
        if limited(handle):
            return render_template(
                "login.html",
                mode="login",
                error="Too many attempts. Wait five minutes.",
            ), 429
        u = one("SELECT * FROM accounts WHERE handle=?", handle)
        if (
            not verify_pass(u, request.form.get("password", ""))
            or not u
            or not u["active"]
        ):
            miss(handle, "Sign-in declined")
            return render_template(
                "login.html",
                mode="login",
                error="Sign-in failed. Check your username and password.",
            ), 401
        session.clear()
        session.update(pending=handle, deadline=now() + CHALLENGE)
        return redirect(url_for("auth.otp"))
    return render_template("login.html", mode="login")


@bp.route("/otp", methods=["GET", "POST"])
def otp():
    if g.user:
        return redirect(url_for("web.home"))
    if "pending" not in session or now() >= session["deadline"]:
        session.clear()
        flash("Sign in again to request a new challenge.", "warn")
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        begin()
        handle = session["pending"]
        u = one("SELECT * FROM accounts WHERE handle=? AND active=1", handle)
        if not u or limited(handle):
            session.clear()
            return redirect(url_for("auth.login"))
        secret = keys().recover(u["otp"], "otp:" + handle).decode()
        step = otp_step(secret, request.form.get("code", "").strip(), u["last_step"])
        if step is None:
            miss(handle, "Code declined")
            return render_template(
                "login.html",
                mode="otp",
                error="Invalid or already used. Try the next code.",
            ), 401
        db().execute("UPDATE accounts SET last_step=? WHERE id=?", (step, u["id"]))
        db().execute("DELETE FROM misses WHERE handle=?", (handle,))
        start_session(u["id"])
        log("Signed in", "Password + TOTP", actor=handle)
        return redirect(url_for("web.home"))
    return render_template("login.html", mode="otp")


@bp.route("/activate", methods=["GET", "POST"])
def activate():
    if g.user:
        return redirect(url_for("web.home"))
    if request.method == "POST":
        digest = sha(request.form.get("token", "").strip().encode())
        if one("SELECT 1 FROM invitations WHERE token=? AND expires>?", digest, now()):
            session.clear()
            session.update(invitation=digest, deadline=now() + 600)
            return redirect(url_for("auth.enrol"))
        return render_template(
            "login.html",
            mode="activate",
            error="Invalid, expired or previously used code.",
        ), 400
    return render_template("login.html", mode="activate")


@bp.route("/enrol", methods=["GET", "POST"])
def enrol():
    if g.user:
        return redirect(url_for("web.home"))
    if request.method == "POST":
        begin()
    token = session.get("invitation", "")
    inv = one("SELECT * FROM invitations WHERE token=? AND expires>?", token, now())
    if not inv or now() >= session.get("deadline", 0):
        return redirect(url_for("auth.activate"))
    secret = keys().recover(inv["otp"], "invite:" + token).decode()
    handle = inv["handle"]
    error = ""
    if request.method == "POST":
        password = request.form.get("password", "")
        step = otp_step(secret, request.form.get("code", "").strip())
        if not strong(password, handle):
            error = "Use a longer, less predictable passphrase without your username or common sequences."
        elif password != request.form.get("confirm", ""):
            error = "The two passwords do not match."
        elif step is None:
            error = "The code did not match. Check your phone clock."
        else:
            uid = create_account(
                handle, inv["name"], inv["role"], inv["course"], password, secret, step
            )
            db().execute("DELETE FROM invitations WHERE token=?", (token,))
            start_session(uid)
            log("Account activated", inv["role"], actor=handle)
            return redirect(url_for("web.home"))
    link = pyotp.TOTP(secret).provisioning_uri(name=handle, issuer_name="ExamVault")
    svg = BytesIO()
    qrcode.make(link, image_factory=SvgPathImage, box_size=6).save(svg)
    return render_template(
        "login.html",
        mode="enrol",
        inv=inv,
        secret=secret,
        qr=base64.b64encode(svg.getvalue()).decode(),
        error=error,
    )


@bp.post("/logout")
@allowed()
def logout():
    db().execute("DELETE FROM sessions WHERE token=?", (sha(session["sid"].encode()),))
    log("Signed out")
    session.clear()
    return redirect(url_for("auth.login"))


@bp.route("/people", methods=["GET", "POST"])
@allowed("admin")
def people():
    token = None
    if request.method == "POST":
        try:
            token = invite(
                request.form.get("handle", "").strip().lower(),
                request.form.get("name", "").strip(),
                request.form.get("role", ""),
                request.form.get("course", "").upper().strip(),
            )
        except ValueError as e:
            flash(str(e), "error")
    return render_template(
        "people.html",
        title="People & access",
        token=token,
        accounts=rows(
            "SELECT a.*,m.until FROM accounts a LEFT JOIN misses m ON a.handle=m.handle ORDER BY a.active DESC,a.name"
        ),
        invitations=rows(
            "SELECT * FROM invitations WHERE expires>? ORDER BY expires DESC", now()
        ),
    )


@bp.post("/people/<int:uid>/<action>")
@allowed("admin")
def change(uid, action):
    u = one("SELECT * FROM accounts WHERE id=?", uid)
    if uid == g.user["id"] or not u or action not in ("enable", "disable", "unlock"):
        abort(400)
    if action == "unlock":
        db().execute("DELETE FROM misses WHERE handle=?", (u["handle"],))
    else:
        db().execute(
            "UPDATE accounts SET active=? WHERE id=?", (int(action == "enable"), uid)
        )
        db().execute("DELETE FROM sessions WHERE uid=?", (uid,))
    log(
        "Account "
        + {"enable": "enabled", "disable": "disabled", "unlock": "unlocked"}[action],
        u["handle"],
    )
    flash("Account updated.", "ok")
    return redirect(url_for("auth.people"))


@bp.post("/withdraw/<handle>")
@allowed("admin")
def withdraw(handle):
    if db().execute("DELETE FROM invitations WHERE handle=?", (handle,)).rowcount:
        log("Invitation withdrawn", handle)
    return redirect(url_for("auth.people"))

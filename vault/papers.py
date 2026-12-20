"""Course scope, timed grants and a single plaintext release route."""

import json
import secrets
from datetime import datetime, timedelta
from io import BytesIO
from zoneinfo import ZoneInfo

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from .auth import allowed
from .crypto import IntegrityError, sha
from .scanner import MAX_FILE, Reject, screen
from .store import db, keys, log, now, one, rows

bp = Blueprint("papers", __name__)
TZ = ZoneInfo("Asia/Karachi")
COLUMNS = """p.id,p.owner,p.title,p.course,p.created,p.size,p.pages,p.scan,p.digest,
            a.name AS teacher, a.verification, r.paper,r.controller,r.recipient,r.opens,r.closes,
            r.issued,r.proof, i.name AS invigilator,i.course AS assigned_course,i.active AS available,
            c.name AS approver,c.active AS controller_active"""
JOINS = """ FROM papers p JOIN accounts a ON a.id=p.owner
          LEFT JOIN grants r ON p.id=r.paper LEFT JOIN accounts i ON i.id=r.recipient
          LEFT JOIN accounts c ON c.id=r.controller """


def save_paper(title, teacher, filename, raw):
    pages, scan = screen(filename, raw)
    p = dict(
        id=secrets.token_hex(8),
        title=title,
        course=teacher["course"],
        created=now(),
        owner=teacher["id"],
        size=len(raw),
        pages=pages,
        scan=scan,
        digest=sha(raw),
    )
    p.update(keys().seal(raw, p, teacher))
    db().execute(
        """INSERT INTO papers VALUES(:id,:title,:course,:owner,:created,:size,:digest,
        :pages,:scan,:wrapped,:nonce,:sealed,:signature)""",
        p,
    )
    log("Paper sealed", f"{p['course']} / {p['id']}", actor=teacher["handle"])
    return p["id"]


def issue(pid, controller, recipient, opens, closes):
    grant = dict(
        paper=pid,
        controller=controller["id"],
        recipient=recipient["id"],
        opens=opens,
        closes=closes,
        issued=now(),
    )
    grant["proof"] = keys().grant_mac(grant)
    db().execute(
        """INSERT OR REPLACE INTO grants VALUES
        (:paper,:controller,:recipient,:opens,:closes,:issued,:proof)""",
        grant,
    )
    log(
        "Release approved",
        f"{pid} / {recipient['handle']} / {format_time(opens)} to {format_time(closes)} PKT",
        actor=controller["handle"],
    )


def format_time(value, fmt="%d %b %Y, %H:%M"):
    return datetime.fromtimestamp(value, TZ).strftime(fmt) if value else "—"


def state(p):
    if not p["paper"]:
        return "Pending"
    if not keys().valid_grant(p):
        return "Blocked"
    if (
        not p["available"]
        or not p["controller_active"]
        or p["assigned_course"] != p["course"]
    ):
        return "Suspended"
    if now() < p["opens"]:
        return "Scheduled"
    return "Open" if now() < p["closes"] else "Closed"


def visible(p, u):
    return (
        u["role"] in ("admin", "controller")
        or (
            u["role"] == "teacher"
            and u["id"] == p["owner"]
            and u["course"] == p["course"]
        )
        or (
            u["role"] == "invigilator"
            and p["recipient"] == u["id"]
            and u["course"] == p["course"]
        )
    )


def all_papers():
    items = rows("SELECT " + COLUMNS + JOINS + " ORDER BY p.created DESC, p.rowid DESC")
    return [dict(p, status=state(p)) for p in items if visible(p, g.user)]


def get(pid, content=False):
    extra = ",p.nonce,p.sealed,p.wrapped,p.signature" if content else ""
    p = one("SELECT " + COLUMNS + extra + JOINS + " WHERE p.id=?", pid)
    if not p or not visible(p, g.user):
        log("Paper access refused", "Paper outside account scope", "alert")
        abort(404)
    return dict(p, status=state(p), fingerprint=sha(p["verification"]))


def checked(p):
    try:
        return keys().open(p, p["verification"])
    except IntegrityError:
        log("Integrity failure", p["id"], "alert")
        abort(409)


def go(pid):
    return redirect(url_for("papers.detail", pid=pid))


@bp.get("/papers")
@allowed()
def index():
    papers = all_papers()
    chosen = request.args.get("state", "All")
    query = request.args.get("q", "").strip()[:100]
    matches = [
        p
        for p in papers
        if (chosen == "All" or p["status"] == chosen)
        and query.casefold()
        in (p["course"] + " " + p["title"] + " " + p["teacher"]).casefold()
    ]
    return render_template(
        "papers.html", title="Paper vault", papers=matches, query=query, chosen=chosen
    )


@bp.route("/upload", methods=["GET", "POST"])
@allowed("teacher")
def upload():
    if request.method == "POST":
        title = " ".join(request.form.get("title", "").split())
        file = request.files.get("paper")
        if not 3 <= len(title) <= 100 or not file:
            flash("Enter a title of 3–100 characters and choose a PDF.", "error")
        else:
            try:
                pid = save_paper(title, g.user, file.filename, file.read(MAX_FILE + 1))
            except Reject as exc:
                flash(str(exc), "error")
                log("Upload rejected", str(exc), "alert")
            else:
                flash("Paper encrypted and signed. It is ready for review.", "ok")
                return go(pid)
    return render_template("upload.html", title="Seal a paper")


@bp.get("/paper/<pid>")
@allowed()
def detail(pid):
    p = get(pid)
    people = (
        rows(
            """SELECT id,name,handle FROM accounts WHERE role='invigilator' AND active=1
                 AND course=? ORDER BY name""",
            p["course"],
        )
        if g.user["role"] == "controller"
        else []
    )
    start = datetime.fromtimestamp(now(), TZ).replace(
        microsecond=0, second=0
    ) + timedelta(minutes=3)
    return render_template(
        "detail.html",
        title="Paper details",
        p=p,
        people=people,
        start=start.strftime("%Y-%m-%dT%H:%M"),
        end=(start + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M"),
    )


@bp.post("/paper/<pid>/schedule")
@allowed("controller")
def schedule(pid):
    p = get(pid, True)
    if p["paper"]:
        flash("Withdraw the existing release before setting a new one.", "warn")
        return go(pid)
    who = one(
        "SELECT * FROM accounts WHERE id=? AND role='invigilator' AND course=? AND active=1",
        request.form.get("recipient"),
        p["course"],
    )
    if not who:
        log("Assignment denied", pid, "alert")
        abort(403)
    try:
        if request.form.get("mode") == "practice" and current_app.config["DEMO"]:
            start = now() + 30
            end = start + 300
        else:

            def parse(key):
                return int(
                    datetime.strptime(request.form.get(key, ""), "%Y-%m-%dT%H:%M")
                    .replace(tzinfo=TZ)
                    .timestamp()
                )

            start, end = parse("start"), parse("end")
        if start <= now() or end <= start or end - start > 12 * 3600:
            raise ValueError()
    except (ValueError, OverflowError, OSError):
        flash(
            "Choose a future start and an end up to 12 hours later. Times use PKT.",
            "error",
        )
        return go(pid)
    checked(p)
    issue(pid, g.user, who, start, end)
    flash("Release approved for " + who["name"] + ".", "ok")
    return go(pid)


@bp.post("/paper/<pid>/withdraw")
@allowed("controller")
def withdraw(pid):
    p = get(pid)
    if p["paper"]:
        db().execute("DELETE FROM grants WHERE paper=?", (pid,))
        log("Release withdrawn", pid, "warn")
        flash("Access withdrawn. The paper is pending review again.", "ok")
    return go(pid)


@bp.post("/paper/<pid>/download")
@allowed("invigilator")
def download(pid):
    p = get(pid, True)
    if p["status"] != "Open":
        log("Download blocked", pid + " / " + p["status"], "alert")
        abort(403)
    raw = checked(p)
    if state(p) != "Open":
        log("Download blocked", pid + " / window ended", "alert")
        abort(403)
    log("PDF released", pid)
    return send_file(
        BytesIO(raw),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=p["course"] + "-" + pid + ".pdf",
        etag=False,
        conditional=False,
    )


@bp.post("/paper/<pid>/encrypted")
@allowed("teacher")
def encrypted(pid):
    p = get(pid, True)
    log("Ciphertext exported", pid)
    return send_file(
        BytesIO(p["nonce"] + p["sealed"]),
        as_attachment=True,
        download_name=pid + ".sealed",
        mimetype="application/octet-stream",
        etag=False,
    )


@bp.post("/paper/<pid>/verify")
@allowed()
def verify(pid):
    p = get(pid, True)
    checked(p)
    action = request.form.get("check", "stored")
    if action == "copy":
        sample = request.files.get("copy")
        if not sample or sha(sample.read(MAX_FILE + 1)) != p["digest"]:
            log("Copy differs", pid, "warn")
            flash("Mismatch. This copy differs from the signed original.", "error")
        else:
            flash(
                "Exact match. The copy and signed original have the same SHA-256 digest.",
                "ok",
            )
            log("Copy matched", pid)
    elif action == "exercise":
        altered = dict(p)
        altered["sealed"] = p["sealed"][:-1] + bytes([p["sealed"][-1] ^ 1])
        try:
            keys().open(altered, p["verification"])
        except IntegrityError:
            flash(
                "Altered copy rejected. The stored original passed verification and was left unchanged.",
                "ok",
            )
            log("Integrity drill passed", pid)
        else:
            abort(500)
    else:
        log("Integrity verified", pid)
        flash(
            "Verified. The signature, encrypted content and SHA-256 digest all match.",
            "ok",
        )
    return go(pid)


@bp.post("/paper/<pid>/receipt")
@allowed()
def receipt(pid):
    p = get(pid, True)
    checked(p)
    content = dict(
        manifest=keys().manifest(p).hex(),
        signature=p["signature"].hex(),
        public_key=p["verification"].hex(),
    )
    log("Signing receipt exported", pid)
    return send_file(
        BytesIO(json.dumps(content, indent=2).encode()),
        as_attachment=True,
        download_name=pid + ".receipt.json",
        mimetype="application/json",
        etag=False,
    )

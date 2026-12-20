"""Role-aware overview, review queue, evidence exports and practice activities."""

import csv
from io import StringIO

from flask import (
    Blueprint,
    Response,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

from .auth import allowed
from .papers import all_papers, format_time
from .store import chain_status, db, log, now, one, rows
from .training import CASES, assess

bp = Blueprint("web", __name__)


def recent(limit=None, term=""):
    sql = "SELECT * FROM events WHERE 1=1"
    args = []
    if g.user["role"] != "admin":
        sql += " AND actor=?"
        args.append(g.user["handle"])
    if term:
        sql += " AND (instr(lower(actor),lower(?)) OR instr(lower(action),lower(?)) OR instr(lower(detail),lower(?)))"
        args.extend([term] * 3)
    sql += " ORDER BY id DESC"
    if limit:
        sql += " LIMIT ?"
        args.append(limit)
    return rows(sql, *args)


def pending_alerts():
    return one("""SELECT count(*) AS n FROM events e LEFT JOIN reviews r ON e.id=r.event
             WHERE e.level='alert' AND r.event IS NULL""")["n"]


@bp.get("/")
@allowed()
def home():
    items = all_papers()
    schedule = sorted(
        [p for p in items if p["status"] in ("Scheduled", "Open")],
        key=lambda p: p["opens"],
    )
    queue = [p for p in items if p["status"] == "Pending"]
    return render_template(
        "home.html",
        title="Overview",
        papers=items[:5],
        total=len(items),
        pending=len(queue),
        scheduled=len([p for p in schedule if p["status"] == "Scheduled"]),
        opened=len([p for p in schedule if p["status"] == "Open"]),
        events=recent(5),
        nextpaper=schedule[0] if schedule else None,
        first=queue[0] if queue else None,
    )


@bp.get("/activity")
@allowed()
def activity():
    term = request.args.get("q", "").strip()[:80]
    return render_template(
        "events.html", title="Activity log", events=recent(250, term), query=term
    )


@bp.get("/alerts")
@allowed("admin")
def alerts():
    alerts = rows("""SELECT e.*,r.created AS reviewed,a.name AS reviewer FROM events e
        LEFT JOIN reviews r ON e.id=r.event LEFT JOIN accounts a ON r.reviewer=a.id
        WHERE e.level='alert' ORDER BY r.event IS NULL DESC,e.id DESC""")
    return render_template(
        "events.html", title="Security alerts", events=alerts, alerts=True
    )


@bp.post("/alerts/<int:eid>")
@allowed("admin")
def review(eid):
    if not one("SELECT * FROM events WHERE id=? AND level='alert'", eid):
        abort(404)
    if (
        db()
        .execute(
            "INSERT OR IGNORE INTO reviews VALUES(?,?,?)", (eid, g.user["id"], now())
        )
        .rowcount
    ):
        log("Alert reviewed", f"Event {eid}")
    return redirect(url_for("web.alerts"))


def csv_value(value):
    value = str(value)
    return (
        "'" + value
        if value.lstrip().startswith(("=", "+", "-", "@"))
        or value.startswith(("\n", "\r", "\t"))
        else value
    )


@bp.get("/report")
@allowed("admin")
def report():
    return render_template(
        "report.html",
        title="Security report",
        papers=all_papers(),
        stats=rows(
            "SELECT action,count(*) AS n FROM events GROUP BY action ORDER BY n DESC, action"
        ),
        accounts=rows("""SELECT a.name,a.role,a.active,(SELECT score FROM results WHERE uid=a.id ORDER BY id DESC LIMIT 1)
                      AS score FROM accounts a ORDER BY a.name"""),
        chain=chain_status(),
        total=len(CASES),
    )


@bp.post("/export")
@allowed("admin")
def export():
    log("Audit exported", "CSV")
    body = StringIO()
    writer = csv.writer(body)
    writer.writerow(
        (
            "Event",
            "Time (PKT)",
            "User",
            "Action",
            "Detail",
            "Severity",
            "Previous MAC",
            "MAC",
        )
    )
    for r in recent():
        writer.writerow(
            [
                csv_value(v)
                for v in (
                    r["id"],
                    format_time(r["created"], "%Y-%m-%d %H:%M:%S"),
                    r["actor"],
                    r["action"],
                    r["detail"],
                    r["level"],
                    r["previous"],
                    r["mac"],
                )
            ]
        )
    return Response(
        "\ufeff" + body.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=examvault-audit.csv"},
    )


@bp.route("/awareness", methods=["GET", "POST"])
@allowed()
def awareness():
    results = None
    flags = None
    if request.method == "POST":
        if request.form.get("mode") == "analyse":
            message = request.form.get("message", "").strip()
            if not message or len(message) > 4000:
                flash("Enter between 1 and 4,000 characters.", "warn")
            else:
                flags = assess(message)
                log("Practice message checked", f"{len(flags)} cues")
        else:
            results = [
                request.form.get("q" + str(i)) == c[2] for i, c in enumerate(CASES)
            ]
            score = sum(results)
            db().execute(
                "INSERT INTO results(uid,created,score,total) VALUES(?,?,?,?)",
                (g.user["id"], now(), score, len(CASES)),
            )
            log("Awareness exercise", f"{score}/{len(CASES)}")
    best = one("SELECT max(score) AS n FROM results WHERE uid=?", g.user["id"])["n"]
    return render_template(
        "learn.html",
        title="Phishing awareness",
        cases=CASES,
        results=results,
        best=best,
        flags=flags,
    )


@bp.get("/controls")
@allowed()
def controls():
    return render_template("controls.html", title="Security controls")

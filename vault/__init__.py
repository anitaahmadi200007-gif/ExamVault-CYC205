"""ExamVault application factory. Use run.py to serve only on the loopback interface."""

from io import BytesIO
from pathlib import Path

from flask import Flask, Request, abort, g, render_template, request
from flask_wtf.csrf import CSRFError, CSRFProtect

from . import auth, papers, store, web
from .crypto import Keys


class MemoryUpload(Request):
    """Keep incoming multipart files in memory within the six MiB request cap."""

    def _get_file_stream(
        self, total_content_length, content_type, filename=None, content_length=None
    ):
        return BytesIO()


def create_app(directory, **config):
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    app = Flask(__name__)
    app.request_class = MemoryUpload
    app.extensions["keys"] = keys = Keys(directory)
    app.config.update(
        DB=str(directory / "vault.db"),
        SECRET_KEY=keys.derive("session signing"),
        WTF_CSRF_SECRET_KEY=keys.derive("csrf signing"),
        WTF_CSRF_TIME_LIMIT=1200,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_NAME="__Host-examvault",
        MAX_CONTENT_LENGTH=6 * 1024 * 1024,
        MAX_FORM_PARTS=25,
        MAX_FORM_MEMORY_SIZE=512 * 1024,
        TRUSTED_HOSTS=["localhost", "127.0.0.1"],
        CLAMAV=False,
        DEMO=False,
    )
    app.config.update(config)
    app.config["SESSION_COOKIE_NAME"] = (
        "__Host-evdemo" if app.config["DEMO"] else "__Host-examvault"
    )
    app.teardown_appcontext(store.close_db)
    with app.app_context():
        store.initialise()

    @app.before_request
    def guard():
        g.user = None
        if not request.is_secure:
            abort(400)
        if request.endpoint != "static":
            if request.method == "POST":
                store.begin()
            auth.current_user()

    CSRFProtect(app)
    for bp in (auth.bp, papers.bp, web.bp):
        app.register_blueprint(bp)

    @app.after_request
    def finish(response):
        if "db" in g:
            if response.status_code >= 500:
                store.db().rollback()
            else:
                store.db().commit()
        response.headers.update(
            {
                "Cache-Control": "no-store, private",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "same-origin",
                "X-Frame-Options": "DENY",
                "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
                "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'; img-src 'self' data:; base-uri 'none'; form-action 'self'",
            }
        )
        return response

    @app.context_processor
    def context():
        return dict(
            user=g.get("user"),
            roles=auth.ROLES,
            demo=app.config["DEMO"],
            clam=app.config["CLAMAV"],
            ts=store.now(),
            alert_count=web.pending_alerts()
            if g.get("user") and g.user["role"] == "admin"
            else 0,
        )

    app.add_template_filter(papers.format_time, "pkt")

    @app.errorhandler(CSRFError)
    def invalid(_e):
        return render_template(
            "error.html",
            code=400,
            title="Refresh required",
            message="The form expired or the request could not be verified. Reload the page and try again.",
        ), 400

    def failure(e):
        messages = {
            400: (
                "Request rejected",
                "Use the local HTTPS address and check your form.",
            ),
            403: (
                "Access denied",
                "Your role, paper assignment or release window does not allow this action.",
            ),
            404: ("Unavailable", "This page is missing or outside your access scope."),
            405: (
                "Action unavailable",
                "Use the controls on the page to perform this action.",
            ),
            409: (
                "Integrity check failed",
                "The file or its signed details changed. No PDF was released. Alert an administrator.",
            ),
            413: ("File too large", "Choose a PDF of 5 MiB or less."),
            500: (
                "Unable to finish",
                "The change was rolled back. Check the local service console.",
            ),
        }
        title, message = messages[e.code]
        return render_template(
            "error.html", title=title, code=e.code, message=message
        ), e.code

    for code in (400, 403, 404, 405, 409, 413, 500):
        app.register_error_handler(code, failure)
    return app

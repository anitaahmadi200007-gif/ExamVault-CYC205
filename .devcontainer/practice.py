"""Launch an isolated practice vault for the current GitHub Codespace."""

import fcntl
import http.client
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pyotp
from flask import g, request, session
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.serving import make_server

from run import Quiet
from vault import create_app
from vault.auth import limited
from vault.crypto import local_tls
from vault.demo import DEMO_USERS, seed
from vault.store import now, one

DATA = ROOT / "var" / "codespaces"
PORT = 8443
LOCAL = "127.0.0.1"


def practice_app(host, directory=DATA):
    app = create_app(directory, DEMO=True, CODESPACES_DEMO=True,
                     TRUSTED_HOSTS=[host, LOCAL, "localhost"])
    # GitHub may pass the browser's original host in the last forwarded hop.
    # Keep the exact host allowlist, TLS, secure cookies and CSRF checks.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=0, x_proto=0, x_host=1)
    with app.app_context():
        cards = seed(directory)
        # Only the original five fictional accounts have a classroom display.
        samples = {name: pyotp.TOTP(cards[name]["secret"]) for name, _, _ in DEMO_USERS}

    @app.context_processor
    def classroom():
        if not app.config["DEMO"] or g.get("user") or request.endpoint != "auth.otp":
            return {}
        handle = session.get("pending")
        stamp = now()
        deadline = session.get("deadline", 0)
        if handle not in samples or stamp >= deadline or limited(handle):
            return {}
        user = one("SELECT last_step FROM accounts WHERE handle=? AND active=1", handle)
        if user is None:
            return {}
        # The existing password challenge and one-use check still govern sign-in.
        step = stamp // 30
        return {
            "practice_code": samples[handle].at(stamp) if step > user["last_step"] else "",
            "refresh_in": min(30 - stamp % 30, deadline - stamp),
        }

    return app


def serve(host):
    app = practice_app(host)
    cert, key, _ = local_tls(DATA)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    with make_server(LOCAL, PORT, app, threaded=True, ssl_context=context,
                     request_handler=Quiet) as server:
        server.serve_forever()


def ready(host):
    try:
        context = ssl.create_default_context(cafile=str(DATA / "localhost.crt"))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        client = http.client.HTTPSConnection(LOCAL, PORT, context=context, timeout=2)
        try:
            client.request("GET", "/login", headers={"Host": host})
            response = client.getresponse()
            return response.status == 200 and b"Practice workspace" in response.read()
        finally:
            client.close()
    except (OSError, http.client.HTTPException):
        return False


def ensure_running(host):
    # Connecting a second browser tab must not start another server.
    with (DATA / "start.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if ready(host):
            return
        with (DATA / "server.log").open("w") as log:
            process = subprocess.Popen(
                [sys.executable, __file__, "serve"],
                cwd=ROOT, start_new_session=True, stdin=subprocess.DEVNULL,
                stdout=log, stderr=subprocess.STDOUT,
            )
        for _ in range(100):
            if process.poll() is not None:
                break
            if ready(host):
                return
            time.sleep(0.2)
        raise SystemExit("ExamVault did not start. Check var/codespaces/server.log.")


def panel(cards):
    print("Practice accounts only. Ctrl+C closes this panel, leaving the app running.")
    while True:
        now = int(time.time())
        print(f"\n{'Username':<15}{'Password':<21}One-time code")
        for name, card in cards.items():
            code = pyotp.TOTP(card["secret"]).at(now)
            print(f"{name:<15}{card['password']:<21}{code}")
        print("Codes refresh every 30 seconds.", flush=True)
        time.sleep(30 - now % 30)


def main():
    os.umask(0o077)
    name = os.getenv("CODESPACE_NAME")
    domain = os.getenv("GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN", "app.github.dev")
    if not name or os.getenv("CODESPACES") != "true":
        raise SystemExit("Open the codespaces-demo branch in GitHub Codespaces.")
    host = f"{name}-{PORT}.{domain}"
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    mode = sys.argv[1]
    if mode == "serve":
        serve(host)
        return
    ensure_running(host)
    print(f"ExamVault is ready. Open https://{host} in a separate browser tab.")
    if mode == "panel" and sys.stdout.isatty():
        # Only print the full table in an interactive practice terminal.
        cards = json.loads((DATA / "practice.json").read_text(encoding="utf-8"))
        try:
            panel(cards)
        except KeyboardInterrupt:
            print("Sign-in panel closed. Run bash demo to reopen it.")
    else:
        print("Run bash demo in the Codespaces terminal for practice sign-in details.")


if __name__ == "__main__":
    main()

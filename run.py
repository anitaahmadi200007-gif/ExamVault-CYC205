"""Start a local teaching server, or display the separate practice code panel."""

import argparse
import logging
import os
import ssl
import sys
import threading
import time
import webbrowser
from pathlib import Path

import pyotp
from werkzeug.serving import WSGIRequestHandler, make_server

from vault import create_app
from vault.auth import invite
from vault.crypto import local_tls
from vault.demo import seed
from vault.store import db, one

ROOT = Path(__file__).resolve().parent


class Quiet(WSGIRequestHandler):
    def log_request(self, *args, **kwargs):
        pass


def panel(cards):
    """Only for fake accounts. Personal accounts use an independent authenticator."""
    last = None
    while True:
        step = int(time.time()) // 30
        if step != last:
            print(
                "\nPRACTICE ONLY   |   New codes every 30 seconds   |   "
                + time.strftime("%H:%M:%S")
            )
            print(f"{'Username':<17}{'Password':<22}One-time code")
            print("-" * 54)
            for name, c in cards.items():
                print(
                    f"{name:<17}{c['password']:<22}{pyotp.TOTP(c['secret']).now()}",
                    flush=True,
                )
            print("Keep this window open. Ctrl+C stops the server.", flush=True)
            last = step
        time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser(description="ExamVault local HTTPS workspace")
    parser.add_argument(
        "--demo", action="store_true", help="separate sandbox with synthetic papers"
    )
    parser.add_argument(
        "--clamav", action="store_true", help="require clamscan for every upload"
    )
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    if os.name != "nt":
        os.umask(0o077)
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    directory = ROOT / "var" / ("practice" if args.demo else "personal")
    port = 8443 if args.demo else 8444
    app = create_app(directory, DEMO=args.demo, CLAMAV=args.clamav)
    cert, key, fp = local_tls(directory)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    with make_server(
        "127.0.0.1", port, app, threaded=True, ssl_context=ctx, request_handler=Quiet
    ) as server:
        url = f"https://127.0.0.1:{port}"
        print(
            "\nExamVault / " + ("PRACTICE" if args.demo else "PERSONAL") + "   " + url
        )
        print(
            "Self-signed local certificate. Compare this SHA-256 fingerprint in the browser:"
        )
        print(fp.upper(), flush=True)
        print(
            "File policy: PDF + YARA"
            + (" + ClamAV required" if args.clamav else " (ClamAV off)")
        )
        with app.app_context():
            if args.demo:
                cards = seed(directory)
            elif not one("SELECT 1 FROM accounts"):
                token = invite("admin", "Vault administrator", "admin", "*")
                db().commit()
                print(
                    "\nFirst launch: choose Activate account. Use this one-time invitation:\n"
                    + token,
                    flush=True,
                )
                print(
                    "Set up a phone authenticator. Restart before enrolment to replace this invitation."
                )
        if not args.no_browser:
            threading.Timer(1, lambda: webbrowser.open(url)).start()
        try:
            if args.demo:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    panel(cards)
                finally:
                    server.shutdown()
            else:
                print("Keep this window open. Ctrl+C stops the server.", flush=True)
                server.serve_forever()
        except KeyboardInterrupt:
            print("\nServer stopped.")


if __name__ == "__main__":
    if sys.version_info < (3, 11):
        raise SystemExit("Install Python 3.12 (64-bit).")
    main()

"""Optional end-to-end classroom test. Starts a fresh practice server in a temporary folder."""

import hashlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pyotp
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def run_walkthrough(out):
    cfg = json.load(open("var/practice/practice.json"))
    url = "https://127.0.0.1:8443"
    cert = ssl.PEM_cert_to_DER_cert(Path("var/practice/localhost.crt").read_text())
    with ssl.create_default_context(cafile="var/practice/localhost.crt").wrap_socket(
        socket.socket(), server_hostname="127.0.0.1"
    ) as s:
        s.connect(("127.0.0.1", 8443))
        assert s.getpeercert(True) == cert
        print(s.version(), s.cipher()[0])
    with sync_playwright() as pw:
        b = pw.chromium.launch(executable_path=os.environ.get("EV_CHROMIUM") or None)
        errors = []

        def new(width=1440, height=930):
            ctx = b.new_context(
                viewport={"width": width, "height": height},
                ignore_https_errors=True,
                locale="en-GB",
            )
            page = ctx.new_page()
            page.set_default_timeout(6000)
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.on(
                "response",
                lambda r: (
                    errors.append(str(r.status) + " " + r.url)
                    if r.status >= 500
                    else None
                ),
            )
            return page

        def snap(page, label):
            page.wait_for_load_state()
            page.screenshot(path=out / f"{label}.png", full_page=True)
            print(label, page.url, page.title(), flush=True)
            assert page.evaluate(
                "document.documentElement.scrollWidth<=window.innerWidth"
            ), "horizontal overflow " + label

        def login(name):
            p = new()
            p.goto(url + "/login")
            if name == "teacher":
                snap(p, "01-signin")
            p.fill("[name=handle]", name)
            p.fill("[name=password]", cfg[name]["password"])
            p.get_by_role("button", name="Continue").click()
            p.fill("input[name=code]", pyotp.TOTP(cfg[name]["secret"]).now())
            p.get_by_role("button", name="Verify & sign in").click()
            if p.url.endswith("/otp") and "already used" in p.inner_text("body"):
                time.sleep(31 - time.time() % 30)
                p.fill("input[name=code]", pyotp.TOTP(cfg[name]["secret"]).now())
                p.get_by_role("button", name="Verify & sign in").click()
            assert p.title().startswith("Overview"), p.inner_text("body")
            return p

        t = login("teacher")
        snap(t, "02-teacher")
        t.goto(url + "/upload")
        snap(t, "03-upload")
        t.fill("[name=title]", "File integrity · Paper C")
        t.set_input_files("[name=paper]", "samples/Blocked-Training.pdf")
        t.get_by_role("button", name="Encrypt & sign").click()
        assert "YARA blocked" in t.inner_text("body")
        snap(t, "04-block")
        t.set_input_files("[name=paper]", "samples/Paper-C.pdf")
        t.get_by_role("button", name="Encrypt & sign").click()
        snap(t, "05-detail")
        paper = t.url
        assert "/paper/" in paper
        t.get_by_role("button", name="Test an altered copy").click()
        assert "Altered copy rejected" in t.inner_text("body")
        snap(t, "06-verified")
        c = login("controller")
        i = login("invigilator")
        reserve = login("reserve")
        admin = login("admin")
        c.goto(paper)
        snap(c, "07-controller")
        c.select_option("select[name=recipient]", label="Noor Ali (invigilator)")
        c.get_by_role("button", name="Start 30-second demo").click()
        snap(c, "08-approved")
        i.goto(paper)
        snap(i, "09-countdown")
        with i.expect_response("**/download") as denied:
            i.get_by_role("button", name="Check download permission").click()
        assert denied.value.status == 403, denied.value.status
        snap(i, "10-denied")
        i.get_by_role("link", name="Return to release").click()
        assert reserve.goto(paper).status == 404
        snap(reserve, "11-other")
        for page in ["alerts", "people", "activity", "report", "controls", "awareness"]:
            admin.goto(url + "/" + page)
            snap(admin, "12-" + page)
        admin.fill("textarea", "Urgent! Send your password immediately.")
        admin.get_by_role("button", name="Check for cues").click()
        assert "2 cues" in admin.inner_text("body")
        for n, v in enumerate(["routine", "report", "report", "routine", "report"]):
            admin.locator(f"input[name=q{n}][value={v}]").check()
        admin.get_by_role("button", name="Check my answers").click()
        assert "Score 5 / 5" in admin.inner_text("body")
        snap(admin, "13-quiz")
        admin.goto(url + "/")
        snap(admin, "14-admin")
        admin.set_viewport_size({"width": 390, "height": 844})
        for pg in ["", "papers", "report", "alerts", "people", "awareness"]:
            admin.goto(url + "/" + pg)
            snap(admin, "15-mobile-" + (pg or "overview"))
        i.get_by_role("button", name="Download verified PDF").wait_for(timeout=43000)
        snap(i, "16-open")
        with i.expect_download() as dl:
            i.get_by_role("button", name="Download verified PDF").click()
        data = dl.value.path().read_bytes()
        assert data == Path("samples/Paper-C.pdf").read_bytes()
        i.locator("summary").click()
        with i.expect_download() as proof:
            i.get_by_role("button", name="Download signing receipt").click()
        receipt = json.loads(proof.value.path().read_bytes())
        assert len(bytes.fromhex(receipt["signature"])) == 64
        print("Downloaded SHA-256", hashlib.sha256(data).hexdigest(), flush=True)
        admin.set_viewport_size({"width": 1440, "height": 930})
        admin.goto(url + "/report")
        snap(admin, "17-report")
        assert "Audit chain verified" in admin.inner_text("body")
        admin.goto(url + "/alerts")
        admin.get_by_role("button", name="Mark reviewed").first.click()
        with admin.expect_download() as dl:
            admin.get_by_role("button", name="Full audit CSV").click()
        assert "PDF released" in dl.value.path().read_text(encoding="utf8")
        snap(admin, "18-reviewed")
        c.on("dialog", lambda dialog: dialog.accept())
        c.get_by_role("button", name="Withdraw release").click()
        i.reload()
        assert i.title().startswith("Unavailable")
        assert not errors, errors
        print(
            "PASS: four-role browser workflow, two refusals, exact file, audit export, withdrawal, mobile checks.",
            flush=True,
        )
        b.close()


if __name__ == "__main__":
    if (ROOT / "var" / "practice" / "vault.db").exists():
        print("Using disposable data. Existing accounts are left alone.")
    out = ROOT / "browser-results" / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for folder in ["vault", "samples"]:
            shutil.copytree(ROOT / folder, directory / folder)
        shutil.copy(ROOT / "run.py", directory / "run.py")
        with (directory / "console.log").open("w", encoding="utf8") as logfile:
            process = subprocess.Popen(
                [sys.executable, "run.py", "--demo", "--no-browser"],
                cwd=directory,
                stdout=logfile,
                stderr=subprocess.STDOUT,
            )
            try:
                for _ in range(100):
                    if process.poll() is not None:
                        raise RuntimeError(
                            "Server did not start. Stop the existing demo first."
                        )
                    if "Keep this window open" in (directory / "console.log").read_text(
                        encoding="utf8", errors="replace"
                    ):
                        break
                    time.sleep(0.25)
                else:
                    raise RuntimeError("Local server startup timed out")
                os.chdir(directory)
                run_walkthrough(out)
            finally:
                os.chdir(ROOT)
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=10)

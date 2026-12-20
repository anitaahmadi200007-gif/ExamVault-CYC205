"""Reproducible, offline functional checks with disposable accounts and synthetic PDFs."""

import io
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pyotp

from tools.verify_receipt import verify as verify_receipt
from vault import create_app
from vault.auth import create_account, invite, strong
from vault.crypto import sha
from vault.demo import seed
from vault.papers import format_time
from vault.scanner import Reject, screen
from vault.store import chain_status, db, keys, one
from vault.training import assess
from vault.web import csv_value

BASE = "https://localhost"
SAMPLES = Path(__file__).resolve().parents[1] / "samples"
PDF = (SAMPLES / "Paper-C.pdf").read_bytes()
START = 1800000000


class Workspace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = tempfile.TemporaryDirectory()
        directory = Path(cls.fixture.name)
        fixture = create_app(directory, TESTING=True, DEMO=True, CLOCK=lambda: START)
        with fixture.app_context():
            cls.cards = seed(directory)
            cls.pid = one("SELECT id FROM papers WHERE title LIKE 'Authentication%'")[
                "id"
            ]
            cls.invigilator = one("SELECT id FROM accounts WHERE handle='invigilator'")[
                "id"
            ]
            cls.other = create_account(
                "external",
                "External examiner",
                "invigilator",
                "CSC-100",
                "test passphrase only",
                pyotp.random_base32(),
            )
            db().commit()

    @classmethod
    def tearDownClass(cls):
        cls.fixture.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        shutil.copytree(self.fixture.name, self.temp.name, dirs_exist_ok=True)
        self.clock = START
        self.app = create_app(
            self.temp.name, TESTING=True, DEMO=True, CLOCK=lambda: self.clock
        )
        self.page = "/paper/" + self.pid

    def read(self, sql, *args):
        with self.app.app_context():
            return one(sql, *args)

    def update(self, sql, *args):
        with self.app.app_context():
            db().execute(sql, args)
            db().commit()

    def get(self, c, path):
        return c.get(path, base_url=BASE)

    def post(self, c, path, source="/", **data):
        page = self.get(c, source)
        tok = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
        self.assertIsNotNone(tok, (source, page.status_code))
        data["csrf_token"] = tok[1].decode()
        return c.post(
            path, data=data, base_url=BASE, headers={"Referer": BASE + source}
        )

    def password(self, c, handle):
        return self.post(
            c,
            "/login",
            "/login",
            handle=handle,
            password=self.cards[handle]["password"],
        )

    def login(self, handle):
        c = self.app.test_client()
        self.assertEqual(self.password(c, handle).status_code, 302)
        code = pyotp.TOTP(self.cards[handle]["secret"]).at(self.clock)
        self.assertEqual(self.post(c, "/otp", "/otp", code=code).status_code, 302)
        return c

    def grant(self):
        c = self.login("controller")
        resp = self.post(
            c, self.page + "/schedule", recipient=self.invigilator, mode="practice"
        )
        self.assertEqual(resp.status_code, 302)
        return c

    def test_cookies_and_headers(self):
        r = self.get(self.app.test_client(), "/login")
        for name in ("HttpOnly", "SameSite=Strict", "Secure"):
            self.assertIn(name, r.headers["Set-Cookie"])
        self.assertIn("no-store", r.headers["Cache-Control"])
        self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])

    def test_http_and_missing_csrf_rejected(self):
        c = self.app.test_client()
        self.assertEqual(c.get("/login", base_url="http://localhost").status_code, 400)
        self.assertEqual(c.post("/login", base_url=BASE).status_code, 400)

    def test_password_alone_cannot_authorise(self):
        c = self.app.test_client()
        self.password(c, "admin")
        self.assertEqual(self.get(c, "/people").status_code, 302)
        self.clock += 181
        self.assertEqual(self.get(c, "/otp").status_code, 302)

    def test_reused_code_declined(self):
        c = self.login("teacher")
        self.post(c, "/logout")
        self.password(c, "teacher")
        self.assertEqual(
            self.post(
                c,
                "/otp",
                "/otp",
                code=pyotp.TOTP(self.cards["teacher"]["secret"]).at(self.clock),
            ).status_code,
            401,
        )

    def test_temporary_lock_creates_alert_and_expires(self):
        c = self.app.test_client()
        for _ in range(5):
            self.post(
                c,
                "/login",
                "/login",
                handle="reserve",
                password="fixed wrong test input",
            )
        self.assertEqual(self.password(c, "reserve").status_code, 429)
        self.assertEqual(
            self.read("SELECT count(*) n FROM events WHERE level='alert'")["n"], 1
        )
        self.clock += 301
        self.assertEqual(self.password(c, "reserve").status_code, 302)

    def test_admin_unlock_and_review(self):
        c = self.login("admin")
        other = self.app.test_client()
        for _ in range(5):
            self.post(
                other,
                "/login",
                "/login",
                handle="invigilator",
                password="fixed wrong test input",
            )
        e = self.read("SELECT id FROM events WHERE level='alert'")["id"]
        self.post(c, "/alerts/" + str(e))
        self.post(c, f"/people/{self.invigilator}/unlock")
        self.assertIsNotNone(self.read("SELECT * FROM reviews WHERE event=?", e))
        self.assertEqual(self.password(other, "invigilator").status_code, 302)

    def test_server_expires_idle_session(self):
        c = self.login("controller")
        self.clock += 900
        self.assertEqual(self.get(c, "/papers").status_code, 302)

    def test_disable_ends_session(self):
        i = self.login("invigilator")
        a = self.login("admin")
        self.post(a, f"/people/{self.invigilator}/disable")
        self.assertEqual(self.get(i, "/").status_code, 302)

    def test_admin_cannot_disable_self(self):
        a = self.login("admin")
        uid = self.read("SELECT id FROM accounts WHERE handle='admin'")["id"]
        self.assertEqual(self.post(a, f"/people/{uid}/disable").status_code, 400)

    def test_full_enrolment_including_single_use_invitation(self):
        with self.app.app_context():
            code = invite("lab.teacher", "Tutor Example", "teacher", "CYC-205")
            t = sha(code.encode())
            secret = (
                keys()
                .recover(
                    one("SELECT otp FROM invitations WHERE token=?", t)["otp"],
                    "invite:" + t,
                )
                .decode()
            )
            db().commit()
        c = self.app.test_client()
        self.post(c, "/activate", "/activate", token=code)
        self.assertIn(b"data:image/svg+xml;base64", self.get(c, "/enrol").data)
        password = "green theatre river moon!"
        r = self.post(
            c,
            "/enrol",
            "/enrol",
            password=password,
            confirm=password,
            code=pyotp.TOTP(secret).at(self.clock),
        )
        self.assertEqual(r.status_code, 302)
        u = self.read("SELECT * FROM accounts WHERE handle='lab.teacher'")
        self.assertTrue(u["credential"].startswith("$argon2id$"))
        self.assertNotIn(secret.encode(), u["otp"])
        self.assertEqual(
            self.post(
                self.app.test_client(), "/activate", "/activate", token=code
            ).status_code,
            400,
        )

    def test_expired_invitation(self):
        with self.app.app_context():
            token = invite("visitor", "Guest Reader", "invigilator", "CYC-205")
            db().commit()
        self.clock += 86401
        self.assertEqual(
            self.post(
                self.app.test_client(), "/activate", "/activate", token=token
            ).status_code,
            400,
        )

    def test_passphrase_policy(self):
        self.assertFalse(strong("short", "staff"))
        self.assertFalse(strong("staff in the blue house", "staff"))
        self.assertTrue(strong("orange umbrella in June!", "staff"))

    def test_upload_stores_ciphertext_and_signature(self):
        c = self.login("teacher")
        r = self.post(
            c, "/upload", title="Practical", paper=(io.BytesIO(PDF), "exam.pdf")
        )
        self.assertEqual(r.status_code, 302)
        p = self.read("SELECT * FROM papers WHERE title='Practical'")
        self.assertNotIn(b"%PDF", p["sealed"])
        self.assertEqual(len(p["signature"]), 64)
        self.assertEqual(p["digest"], sha(PDF))
        self.assertEqual(len(p["wrapped"]), 384)

    def test_two_uploads_produce_different_ciphertexts(self):
        c = self.login("teacher")
        for title in ["First", "Second"]:
            self.post(c, "/upload", title=title, paper=(io.BytesIO(PDF), "exam.pdf"))
        self.assertEqual(
            self.read(
                "SELECT count(distinct sealed) n FROM papers WHERE digest=?", sha(PDF)
            )["n"],
            2,
        )

    def test_reject_wrong_format_and_harmless_marker(self):
        for name, content in [
            ("exam.exe", PDF),
            ("exam.pdf", b"not a pdf"),
            ("sample.pdf", (SAMPLES / "Blocked-Training.pdf").read_bytes()),
        ]:
            with self.subTest(name=name), self.assertRaises(Reject):
                screen(name, content)

    def test_maximum_size(self):
        with self.assertRaises(Reject):
            screen("large.pdf", b"%PDF-" + b" " * 5242880 + b"%%EOF")

    def test_clamav_required_but_missing(self):
        self.app.config["CLAMAV"] = True
        with (
            self.app.app_context(),
            patch("vault.scanner.shutil.which", return_value=None),
            self.assertRaises(Reject),
        ):
            screen("exam.pdf", PDF)

    def test_clamav_simulated_status_handling(self):
        self.app.config["CLAMAV"] = True
        with (
            self.app.app_context(),
            patch("vault.scanner.shutil.which", return_value="clamscan"),
            patch("vault.scanner.subprocess.run") as run,
        ):
            run.return_value.returncode = 0
            self.assertIn("ClamAV", screen("exam.pdf", PDF)[1])
            for value in [1, 2]:
                run.return_value.returncode = value
                with self.assertRaises(Reject):
                    screen("exam.pdf", PDF)
            run.side_effect = subprocess.TimeoutExpired("clamscan", 50)
            with self.assertRaises(Reject):
                screen("exam.pdf", PDF)

    def test_controller_cannot_assign_other_course(self):
        c = self.login("controller")
        self.assertEqual(
            self.post(
                c, self.page + "/schedule", recipient=self.other, mode="practice"
            ).status_code,
            403,
        )

    def test_real_schedule_and_pkt_conversion(self):
        c = self.login("controller")
        self.app.config["DEMO"] = False
        start = format_time(self.clock + 60, "%Y-%m-%dT%H:%M")
        end = format_time(self.clock + 3600, "%Y-%m-%dT%H:%M")
        self.post(
            c, self.page + "/schedule", recipient=self.invigilator, start=start, end=end
        )
        row = self.read("SELECT * FROM grants WHERE paper=?", self.pid)
        self.assertEqual(row["opens"], self.clock + 60)
        self.assertEqual(row["closes"], self.clock + 3600)

    def test_invalid_or_inverted_window(self):
        c = self.login("controller")
        self.post(
            c,
            self.page + "/schedule",
            recipient=self.invigilator,
            start="2035-01-01T10:00",
            end="2035-01-01T09:00",
        )
        self.assertIsNone(self.read("SELECT * FROM grants WHERE paper=?", self.pid))

    def test_boundary_before_open_at_open_and_at_close(self):
        self.grant()
        i = self.login("invigilator")
        self.clock += 29
        self.assertEqual(self.post(i, self.page + "/download").status_code, 403)
        self.clock += 1
        r = self.post(i, self.page + "/download")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data, (SAMPLES / "Paper-A.pdf").read_bytes())
        self.assertIn("attachment", r.headers["Content-Disposition"])
        self.clock += 300
        self.assertEqual(self.post(i, self.page + "/download").status_code, 403)

    def test_unassigned_invigilator_and_other_roles(self):
        c = self.grant()
        self.clock += 31
        reserve = self.login("reserve")
        self.assertEqual(self.get(reserve, self.page).status_code, 404)
        self.assertEqual(self.post(reserve, self.page + "/download").status_code, 404)
        for viewer in [self.login("admin"), self.login("teacher"), c]:
            self.assertEqual(
                self.post(viewer, self.page + "/download").status_code, 403
            )

    def test_withdrawal_takes_immediate_effect(self):
        c = self.grant()
        i = self.login("invigilator")
        self.clock += 40
        self.post(c, self.page + "/withdraw")
        self.assertEqual(self.post(i, self.page + "/download").status_code, 404)

    def test_release_metadata_integrity(self):
        self.grant()
        i = self.login("invigilator")
        self.update("UPDATE grants SET opens=opens-1 WHERE paper=?", self.pid)
        self.clock += 31
        self.assertEqual(self.post(i, self.page + "/download").status_code, 403)

    def test_harmless_integrity_drill_preserves_original(self):
        c = self.login("teacher")
        original = self.read("SELECT sealed FROM papers WHERE id=?", self.pid)["sealed"]
        self.post(c, self.page + "/verify", check="exercise")
        self.assertEqual(
            original,
            self.read("SELECT sealed FROM papers WHERE id=?", self.pid)["sealed"],
        )
        self.assertIn(b"Altered copy rejected", self.get(c, self.page).data)

    def test_changed_file_or_signature_blocks_release(self):
        self.grant()
        i = self.login("invigilator")
        self.clock += 31
        for field in ["sealed", "signature", "nonce", "wrapped"]:
            original = self.read("SELECT * FROM papers WHERE id=?", self.pid)[field]
            self.update(
                f"UPDATE papers SET {field}=? WHERE id=?",
                b"\x00" * len(original),
                self.pid,
            )
            self.assertEqual(self.post(i, self.page + "/download").status_code, 409)
            self.update(f"UPDATE papers SET {field}=? WHERE id=?", original, self.pid)

    def test_changed_title_detected(self):
        c = self.login("teacher")
        self.update("UPDATE papers SET title='unexpected' WHERE id=?", self.pid)
        self.assertEqual(self.post(c, self.page + "/verify").status_code, 409)

    def test_local_copy_comparison(self):
        c = self.login("teacher")
        for file, result in [
            ("Paper-A.pdf", b"Exact match"),
            ("Paper-C.pdf", b"Mismatch"),
        ]:
            self.post(
                c,
                self.page + "/verify",
                check="copy",
                copy=(io.BytesIO((SAMPLES / file).read_bytes()), file),
            )
            self.assertIn(result, self.get(c, self.page).data)

    def test_audit_chain_reports_modified_row(self):
        with self.app.app_context():
            self.assertTrue(chain_status()[0])
            db().execute("UPDATE events SET detail='modified fixture' WHERE id=1")
            self.assertEqual(chain_status(), (False, 1))

    def test_message_practice_and_no_text_in_event(self):
        c = self.login("teacher")
        msg = "Urgent! Give me your OTP for FictionalCourse."
        self.assertEqual(len(assess(msg)), 2)
        r = self.post(c, "/awareness", mode="analyse", message=msg)
        self.assertIn(b"2 cues found", r.data)
        self.assertIsNone(
            self.read("SELECT * FROM events WHERE detail LIKE '%FictionalCourse%'")
        )

    def test_offline_signature_receipt(self):
        c = self.login("teacher")
        r = self.post(c, self.page + "/receipt")
        receipt = json.loads(r.data)
        key = sha(
            self.read("SELECT verification FROM accounts WHERE handle='teacher'")[
                "verification"
            ]
        )
        original = (SAMPLES / "Paper-A.pdf").read_bytes()
        self.assertEqual(verify_receipt(receipt, original, key), (self.pid, "CYC-205"))
        with self.assertRaises(ValueError):
            verify_receipt(receipt, original, "wrong fingerprint")
        with self.assertRaises(ValueError):
            verify_receipt(receipt, PDF, key)

    def test_csv_safety_and_permissions(self):
        self.assertTrue(csv_value(" =2+2").startswith("'"))
        self.assertEqual(self.post(self.login("teacher"), "/export").status_code, 403)
        r = self.post(self.login("admin"), "/export")
        self.assertEqual(r.mimetype, "text/csv")
        self.assertIn(b"Audit exported", r.data)


if __name__ == "__main__":
    unittest.main()

"""Run with python .devcontainer/test_practice.py. All accounts are disposable."""

import json
from pathlib import Path
import re
import tempfile
import unittest

import pyotp

from practice import practice_app
from vault import create_app
from vault.auth import create_account
from vault.store import db

HOST = "practice-8443.app.github.dev"
BASE = "https://" + HOST
PANEL = b'id="practice-code"'
CODE = rb'id="practice-code"[^>]*>([0-9]{6})</output>'


class PracticeDisplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workspace = tempfile.TemporaryDirectory()
        cls.addClassCleanup(workspace.cleanup)
        cls.root = Path(workspace.name)
        cls.app = practice_app(HOST, cls.root)
        cls.cards = json.loads((cls.root / "practice.json").read_text())
        with cls.app.app_context():
            create_account("guest", "New teacher", "teacher", "CYC-205",
                           cls.cards["teacher"]["password"], pyotp.random_base32())
            db().commit()

    def setUp(self):
        self.clock = 1800000000
        self.app.config.update(TESTING=True, CLOCK=lambda: self.clock)
        self.client = self.app.test_client()

    def get(self, path):
        return self.client.get(path, base_url=BASE)

    def submit(self, path, **data):
        token = re.search(rb'name="csrf_token" value="([^"]+)"', self.get(path).data)
        data["csrf_token"] = token[1].decode()
        return self.client.post(path, data=data, base_url=BASE,
                                headers={"Referer": BASE + path})

    def challenge(self, handle):
        password = self.cards.get(handle, self.cards["teacher"])["password"]
        response = self.submit("/login", handle=handle, password=password)
        self.assertEqual(response.status_code, 302)
        return self.get("/otp")

    def test_requires_password_and_unexpired_challenge(self):
        self.assertNotIn(PANEL, self.get("/login").data)
        self.assertEqual(self.get("/otp").status_code, 302)
        wrong = self.submit("/login", handle="reserve", password="")
        self.assertEqual(wrong.status_code, 401)
        self.assertNotIn(PANEL, wrong.data)
        self.assertEqual(self.get("/otp").status_code, 302)
        self.assertIn(PANEL, self.challenge("reserve").data)
        self.clock += 180
        self.assertEqual(self.get("/otp").status_code, 302)

    def test_each_sample_sees_its_own_current_code(self):
        self.clock += 120
        for name, card in self.cards.items():
            with self.subTest(account=name):
                self.client = self.app.test_client()
                page = self.challenge(name)
                self.assertIn("no-store", page.headers["Cache-Control"])
                expected = pyotp.TOTP(card["secret"]).at(self.clock).encode()
                self.assertEqual(re.findall(CODE, page.data), [expected])
                self.assertNotIn(card["secret"].encode(), page.data)
                self.assertNotIn(card["password"].encode(), page.data)

    def test_used_step_is_hidden_until_next_interval(self):
        page = self.challenge("controller")
        code = re.search(CODE, page.data)[1].decode()
        self.assertEqual(self.submit("/otp", code=code).status_code, 302)
        self.client = self.app.test_client()
        waiting = self.challenge("controller")
        self.assertIn(PANEL, waiting.data)
        self.assertNotRegex(waiting.data, CODE)
        self.clock += 30
        self.assertRegex(self.get("/otp").data, CODE)

    def test_invited_and_personal_accounts_have_no_display(self):
        self.assertNotIn(PANEL, self.challenge("guest").data)
        # Even a matching sample username cannot turn this on in the local app.
        for demo in (False, True):
            local = create_app(self.root, TESTING=True, DEMO=demo, TRUSTED_HOSTS=[HOST])
            self.client = local.test_client()
            self.assertNotIn(PANEL, self.challenge("teacher").data)


if __name__ == "__main__":
    unittest.main()

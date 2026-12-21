import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app as lab


class SecurityRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        db = patch.object(lab, "DB_PATH", str(Path(temp.name) / "target.db"))
        db.start()
        cls.addClassCleanup(db.stop)
        lab.init_db()

    def setUp(self):
        self.client = lab.app.test_client()
        self.login(self.client, "user", "user123")
        self.save("initial")

    def token(self, client, path):
        page = client.get(path).get_data(as_text=True)
        match = re.search(r'name="csrf_token" value="([0-9a-f]{64})"', page)
        self.assertIsNotNone(match)
        return match.group(1)

    def login(self, client, username, password):
        response = client.post("/login", data={
            "username": username, "password": password,
            "csrf_token": self.token(client, "/login"),
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(client.get("/profile").status_code, 200)

    def save(self, bio):
        response = self.client.post("/profile", data={
            "bio": bio, "csrf_token": self.token(self.client, "/profile"),
        })
        self.assertEqual(response.status_code, 302)

    def test_get_does_not_change_bio(self):
        self.assertEqual(self.client.get("/profile?bio=changed").status_code, 200)
        page = self.client.get("/profile").get_data(as_text=True)
        self.assertIn("initial", page)
        self.assertNotIn("changed", page)

    def test_missing_and_invalid_tokens_leave_bio_unchanged(self):
        for data in ({"bio": "changed"}, {"bio": "changed", "csrf_token": "ошибка"}):
            self.assertEqual(self.client.post("/profile", data=data).status_code, 400)
        self.assertIn("initial", self.client.get("/profile").get_data(as_text=True))

    def test_token_from_another_session_is_rejected(self):
        with lab.app.test_client() as other:
            token = self.token(other, "/login")
        response = self.client.post("/profile", data={"bio": "changed", "csrf_token": token})
        self.assertEqual(response.status_code, 400)
        self.assertIn("initial", self.client.get("/profile").get_data(as_text=True))

    def test_valid_edit_is_escaped_in_both_templates(self):
        self.save("<b>bio example</b>")
        admin = lab.app.test_client()
        self.login(admin, "admin", "admin123")
        for client, path in ((self.client, "/profile"), (admin, "/admin")):
            page = client.get(path).get_data(as_text=True)
            self.assertIn("&lt;b&gt;bio example&lt;/b&gt;", page)
            self.assertNotIn("<b>bio example</b>", page)

    def test_login_and_logout_require_tokens(self):
        anonymous = lab.app.test_client()
        self.assertEqual(anonymous.post("/login", data={
            "username": "user", "password": "user123",
        }).status_code, 400)
        self.assertEqual(self.client.post("/logout").status_code, 400)
        token = self.token(self.client, "/profile")
        self.assertEqual(self.client.post("/logout", data={"csrf_token": token}).status_code, 302)
        self.assertEqual(self.client.get("/profile").status_code, 302)

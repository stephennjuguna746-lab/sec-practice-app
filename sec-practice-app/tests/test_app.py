import os
import tempfile
import unittest
import app as lab


class SecurityPracticeLabTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        lab.DB_PATH = os.path.join(self.tmp.name, "test.db")
        lab.init_db()
        self.client = lab.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def test_home_and_challenges_load(self):
        for route in ("/", "/sqli", "/xss", "/authn"):
            self.assertEqual(self.client.get(route).status_code, 200)

    def test_tutor_returns_hint(self):
        response = self.client.get("/api/tutor/sqli?stage=0")
        self.assertEqual(response.status_code, 200)
        self.assertIn("message", response.get_json())

    def test_fixed_sql_login_rejects_injection(self):
        response = self.client.post("/sqli/login", data={
            "mode": "fixed", "username": "admin' -- ", "password": "wrong"
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Access denied", response.data)

    def test_valid_demo_user_login(self):
        response = self.client.post("/sqli/login", data={
            "mode": "fixed", "username": "alice", "password": "sunshine1"
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Access granted", response.data)


if __name__ == "__main__":
    unittest.main()

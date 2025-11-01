import os
import sys
import unittest

# Ensure project root is on sys.path so tests can import auth_module when run from any CWD
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import auth_module


class TestAuth(unittest.TestCase):
    def test_password_hash_and_verify(self):
        pwd = "Secur3P@ss!"
        stored = auth_module.hash_password(pwd)
        self.assertTrue(auth_module.verify_password(stored, pwd))
        self.assertFalse(auth_module.verify_password(stored, "wrongpass"))

    def test_password_uniqueness_salt(self):
        a = auth_module.hash_password("samepassword")
        b = auth_module.hash_password("samepassword")
        # With random salt the stored bytes should differ
        self.assertNotEqual(a, b)


if __name__ == "__main__":
    unittest.main()

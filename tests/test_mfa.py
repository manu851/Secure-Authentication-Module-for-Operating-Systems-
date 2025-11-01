import os
import sys
import unittest
from unittest.mock import patch

# Ensure project root is on sys.path so tests can import auth_module when run from any CWD
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pyotp
import auth_module


class TestMFA(unittest.TestCase):
    def test_verify_totp_with_mocked_users(self):
        username = "testuser"
        secret = pyotp.random_base32()

        # Patch load_users to return our test user with the secret
        with patch('auth_module.load_users', return_value={username: {"totp_secret": secret}}):
            code = pyotp.TOTP(secret).now()
            self.assertTrue(auth_module.verify_totp(username, code))
            # An obviously wrong code should fail
            self.assertFalse(auth_module.verify_totp(username, "000000"))


if __name__ == "__main__":
    unittest.main()

import unittest
import tempfile
import os
import json
import base64

import sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
import auth_module
from cryptography.fernet import Fernet


class TestPersistence(unittest.TestCase):
    def test_save_and_load_users_roundtrip(self):
        # create a temp data file
        fd, path = tempfile.mkstemp(prefix="secure_auth_data", suffix=".json")
        os.close(fd)
        try:
            # Ensure clean
            if os.path.exists(path):
                os.remove(path)

            # Replace DATA_FILE and cipher for test
            key = Fernet.generate_key()
            auth_module.DATA_FILE = path
            auth_module.cipher = Fernet(key)

            users = {
                'alice': {'password_hash': 'deadbeef', 'totp_secret': 'AAA'},
                'bob': {'password_hash': 'cafebabe', 'totp_secret': 'BBB'}
            }
            auth_module.save_users(users)
            loaded = auth_module.load_users()
            self.assertEqual(users, loaded)
        finally:
            try:
                os.remove(path)
            except Exception:
                pass


if __name__ == '__main__':
    unittest.main()

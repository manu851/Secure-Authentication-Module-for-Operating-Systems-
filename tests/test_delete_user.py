import unittest
from unittest.mock import patch, MagicMock

import os, sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
import auth_module


class TestDeleteUser(unittest.TestCase):
    def test_delete_existing_user_calls_save(self):
        users = {
            'alice': {'password_hash': 'aa'},
            'bob': {'password_hash': 'bb'}
        }

        with patch('auth_module.load_users', return_value=users.copy()) as mock_load:
            with patch('auth_module.save_users') as mock_save:
                res = auth_module.delete_user('bob')
                self.assertTrue(res)
                # Ensure save_users called with dict not containing 'bob'
                mock_save.assert_called_once()
                saved_arg = mock_save.call_args[0][0]
                self.assertNotIn('bob', saved_arg)
                self.assertIn('alice', saved_arg)

    def test_delete_nonexistent_user_no_save(self):
        users = {'alice': {'password_hash': 'aa'}}
        with patch('auth_module.load_users', return_value=users.copy()) as mock_load:
            with patch('auth_module.save_users') as mock_save:
                res = auth_module.delete_user('charlie')
                self.assertFalse(res)
                mock_save.assert_not_called()


if __name__ == '__main__':
    unittest.main()

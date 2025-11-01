import os
import base64
import logging

try:
    import keyring
except Exception:
    keyring = None


class KeyStore:
    """Key storage abstraction.

    Attempts to use OS keyring (via keyring package). Falls back to a local file.
    The stored key is a 32-byte base64-encoded Fernet key.
    """

    def __init__(self, service_name="secure_auth", key_name="master_key", file_path="key.key"):
        self.service = service_name
        self.name = key_name
        self.file_path = file_path

    def _read_file_key(self):
        try:
            if not os.path.exists(self.file_path):
                return None
            with open(self.file_path, "rb") as f:
                data = f.read()
            if not data:
                return None
            return data.strip()
        except Exception as e:
            logging.warning(f"Failed to read key file: {e}")
            return None

    def _write_file_key(self, key_bytes: bytes):
        try:
            with open(self.file_path, "wb") as f:
                f.write(key_bytes)
            try:
                os.chmod(self.file_path, 0o600)
            except Exception:
                pass
            return True
        except Exception as e:
            logging.warning(f"Failed to write key file: {e}")
            return False

    def get_key(self) -> bytes:
        # Try keyring first
        if keyring:
            try:
                stored = keyring.get_password(self.service, self.name)
                if stored:
                    return base64.urlsafe_b64decode(stored)
            except Exception as e:
                logging.warning(f"Keyring get failed: {e}")

        # Then file
        file_key = self._read_file_key()
        if file_key:
            return file_key

        # Generate new
        new_key = base64.urlsafe_b64encode(os.urandom(32))
        # Try to store in keyring
        if keyring:
            try:
                keyring.set_password(self.service, self.name, new_key.decode())
                return base64.urlsafe_b64decode(new_key)
            except Exception as e:
                logging.warning(f"Keyring set failed: {e}")
        # Fallback to file
        self._write_file_key(new_key)
        return base64.urlsafe_b64decode(new_key)

    def set_key(self, key_bytes: bytes) -> bool:
        # Accept raw bytes; store base64 in keyring or raw in file
        b64 = base64.urlsafe_b64encode(key_bytes).decode()
        if keyring:
            try:
                keyring.set_password(self.service, self.name, b64)
                return True
            except Exception as e:
                logging.warning(f"Keyring set failed: {e}")
        return self._write_file_key(base64.urlsafe_b64decode(b64))

# auth_module.py - Robust MFA Authentication Module
import os
import sys
import hashlib
import hmac
import base64
import struct
import time
import json
import getpass
import tkinter as tk
from tkinter import messagebox
from cryptography.fernet import Fernet
from utils.keystore import KeyStore
import portalocker
import pyotp
import logging
from datetime import datetime
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

# ------------------- CONFIG & LOGGING -------------------
logging.basicConfig(
    filename='auth.log',
    level=logging.INFO,
    format='%(asctime)s | %(levelname)s | %(message)s'
)

DATA_FILE = "secure_auth_data.json"

# Key management via KeyStore (tries OS keyring, then file fallback)
_keystore = KeyStore()
ENCRYPTION_KEY = _keystore.get_key()
cipher = Fernet(ENCRYPTION_KEY)

# ------------------- USER DATA MANAGEMENT -------------------
def load_users():
    # If file does not exist or is empty, return no users
    if not os.path.exists(DATA_FILE) or os.path.getsize(DATA_FILE) == 0:
        return {}
    try:
        with open(DATA_FILE, "rb") as f:
            try:
                portalocker.lock(f, portalocker.LOCK_SH)
            except Exception:
                pass
            encrypted = f.read()
            try:
                portalocker.unlock(f)
            except Exception:
                pass
        if not encrypted:
            return {}
        data = json.loads(cipher.decrypt(encrypted).decode())
        return data
    except Exception as e:
        logging.error(f"Failed to load users: {e}")
        return {}

def save_users(users):
    try:
        encrypted = cipher.encrypt(json.dumps(users).encode())
        tmp = DATA_FILE + ".tmp"
        with open(tmp, "wb") as f:
            try:
                portalocker.lock(f, portalocker.LOCK_EX)
            except Exception:
                pass
            f.write(encrypted)
            f.flush()
            try:
                os.fsync(f.fileno())
            except Exception:
                pass
            try:
                portalocker.unlock(f)
            except Exception:
                pass
        os.replace(tmp, DATA_FILE)
        try:
            os.chmod(DATA_FILE, 0o600)
        except Exception:
            pass
    except Exception as e:
        logging.error(f"Failed to save users: {e}")

# ------------------- CORE AUTHENTICATION -------------------
def hash_password(password: str) -> bytes:
    """Hash a password. Prefer Argon2 if available; otherwise PBKDF2.

    The stored format is bytes and may be one of:
    - b"argon2$" + argon2-hash string encoded as utf-8
    - b"pbkdf2$" + hex(salt + pwdhash)
    """
    try:
        # prefer argon2 if available
        from argon2 import PasswordHasher
        ph = PasswordHasher()
        token = ph.hash(password)
        return ("argon2$" + token).encode()
    except Exception:
        # fallback to PBKDF2 with salt
        salt = os.urandom(32)
        pwdhash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 200000)
        return ("pbkdf2$" + (salt + pwdhash).hex()).encode()


def verify_password(stored_hash: bytes, password: str) -> bool:
    try:
        raw = stored_hash.decode()
    except Exception:
        return False

    if raw.startswith("argon2$"):
        try:
            from argon2 import PasswordHasher
            ph = PasswordHasher()
            token = raw.split("$", 1)[1]
            ph.verify(token, password)
            return True
        except Exception:
            return False
    elif raw.startswith("pbkdf2$"):
        try:
            hexdata = raw.split("$", 1)[1]
            data = bytes.fromhex(hexdata)
            salt = data[:32]
            stored = data[32:]
            test = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 200000)
            return hmac.compare_digest(test, stored)
        except Exception:
            return False
    else:
        return False

def setup_mfa(username: str):
    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    users = load_users()
    # ensure user exists
    if username not in users:
        users[username] = {}
    users[username]["totp_secret"] = secret
    save_users(users)
    return totp

def verify_totp(username: str, code: str) -> bool:
    users = load_users()
    secret = users.get(username, {}).get("totp_secret")
    if not secret:
        return False
    totp = pyotp.TOTP(secret)
    return totp.verify(code)

# ------------------- GUI & AUTH FLOW -------------------
class AuthApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure MFA Login")
        self.root.geometry("400x500")
        self.username = None
        self.attempts = 0
        self.max_attempts = 5

        self.build_login_screen()

    def build_login_screen(self):
        for widget in self.root.winfo_children():
            widget.destroy()

        tk.Label(self.root, text="Secure Authentication", font=("Arial", 16, "bold")).pack(pady=20)

        tk.Label(self.root, text="Username:").pack()
        self.user_entry = tk.Entry(self.root, width=30)
        self.user_entry.pack(pady=5)

        tk.Label(self.root, text="Password:").pack()
        self.pass_entry = tk.Entry(self.root, show="*", width=30)
        self.pass_entry.pack(pady=5)

        tk.Button(self.root, text="Login", command=self.authenticate).pack(pady=10)

    def authenticate(self):
        username = self.user_entry.get().strip()
        password = self.pass_entry.get()

        if not username or not password:
            messagebox.showerror("Error", "All fields required!")
            return

        users = load_users()
        user_data = users.get(username)

        if not user_data:
            self.log_and_block("User not found")
            return

        stored_hash = bytes.fromhex(user_data["password_hash"])
        if not verify_password(stored_hash, password):
            self.log_and_block("Invalid password")
            return

        self.username = username
        self.show_mfa_screen()

    def show_mfa_screen(self):
        for widget in self.root.winfo_children():
            widget.destroy()

        tk.Label(self.root, text="MFA Required", font=("Arial", 14)).pack(pady=20)
        tk.Label(self.root, text="Enter 6-digit code from authenticator app:").pack()

        self.otp_entry = tk.Entry(self.root, width=20, font=("Arial", 14))
        self.otp_entry.pack(pady=10)

        tk.Button(self.root, text="Verify", command=self.verify_mfa).pack(pady=10)
        tk.Button(self.root, text="Resend Code (Debug)", command=self.resend_code).pack()

    def resend_code(self):
        users = load_users()
        secret = users[self.username]["totp_secret"]
        totp = pyotp.TOTP(secret)
        code = totp.now()
        messagebox.showinfo("TOTP Code (Debug)", f"Current code: {code}\n(Use in authenticator app)")

    def verify_mfa(self):
        code = self.otp_entry.get().strip()
        if len(code) != 6 or not code.isdigit():
            messagebox.showerror("Error", "Enter valid 6-digit code")
            return

        if verify_totp(self.username, code):
            logging.info(f"SUCCESS | User '{self.username}' logged in")
            self.show_dashboard()
        else:
            self.log_and_block("Invalid TOTP")

    def log_and_block(self, reason):
        self.attempts += 1
        logging.warning(f"FAIL | {reason} | User: {self.user_entry.get() or self.username} | Attempt: {self.attempts}")
        if self.attempts >= self.max_attempts:
            logging.critical(f"LOCKOUT | User blocked after {self.attempts} failed attempts")
            messagebox.showerror("Locked", "Too many failed attempts. System locked.")
            self.root.quit()
        else:
            messagebox.showerror("Login Failed", f"{reason}. {self.max_attempts - self.attempts} attempts left.")

    def show_dashboard(self):
        for widget in self.root.winfo_children():
            widget.destroy()

        tk.Label(self.root, text=f"Welcome, {self.username}!", font=("Arial", 16, "bold"), fg="green").pack(pady=20)
        tk.Label(self.root, text="Authentication Successful").pack()

        # Visualization: Login Attempts Chart
        self.plot_login_attempts()

        tk.Button(self.root, text="Logout", command=self.root.quit).pack(pady=20)

    def plot_login_attempts(self):
        logs = []
        try:
            with open('auth.log', 'r') as f:
                for line in f.readlines():
                    # Keep only lines that contain our markers and store the message part
                    if 'FAIL' in line or 'SUCCESS' in line:
                        # split into at most 3 parts: timestamp | level | message
                        parts = [p.strip() for p in line.split('|', 2)]
                        timestamp = parts[0] if len(parts) > 0 else ''
                        message = parts[2] if len(parts) > 2 else ''
                        logs.append((timestamp, message))
        except:
            pass

        if not logs:
            tk.Label(self.root, text="No login history yet.").pack()
            return
        fails = len([1 for x in logs if 'FAIL' in x[1]])
        success = len([1 for x in logs if 'SUCCESS' in x[1]])

        fig, ax = plt.subplots(figsize=(4, 3))
        ax.bar(['Failed', 'Success'], [fails, success], color=['red', 'green'])
        ax.set_title("Login Attempts")
        ax.set_ylabel("Count")

        canvas = FigureCanvasTkAgg(fig, self.root)
        canvas.draw()
        canvas.get_tk_widget().pack(pady=10)

# ------------------- USER REGISTRATION (First Run) -------------------
def register_user():
    print("=== First-Time User Registration ===")
    username = input("Enter username: ").strip()
    password = getpass.getpass("Enter strong password: ")
    confirm = getpass.getpass("Confirm password: ")

    if password != confirm:
        print("Passwords do not match!")
        return False

    users = load_users()
    if username in users:
        print("User already exists!")
        return False

    hashed = hash_password(password)
    totp = pyotp.random_base32()

    users[username] = {
        "password_hash": hashed.hex(),
        "totp_secret": totp,
        "registered": datetime.now().isoformat()
    }
    save_users(users)
    print(f"\nUser '{username}' registered!")
    print("Scan this QR code in Google Authenticator:")
    print(pyotp.TOTP(totp).provisioning_uri(name=username, issuer_name="SecureAuth"))
    return True

# ------------------- PAM INTEGRATION (Linux) -------------------
def pam_auth(username, password, totp_code=None):
    users = load_users()
    user = users.get(username)
    if not user:
        return False

    if not verify_password(bytes.fromhex(user["password_hash"]), password):
        return False

    if not totp_code:
        return False

    return verify_totp(username, totp_code)


def delete_user(username: str) -> bool:
    """Delete a user from the stored users. Returns True if deleted, False if user not found.

    This function is safe to call from scripts. It does not prompt — prompting is handled
    by the CLI path in __main__ when run interactively.
    """
    users = load_users()
    if username in users:
        del users[username]
        save_users(users)
        logging.info(f"User '{username}' deleted")
        return True
    return False

# ------------------- MAIN -------------------
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--register", action="store_true", help="Run interactive user registration and exit")
    parser.add_argument("--nogui", action="store_true", help="Don't launch the GUI after registration")
    parser.add_argument("--delete", metavar="USERNAME", help="Delete a user by username (non-interactive)")
    parser.add_argument("--list", action="store_true", help="List all users")
    args = parser.parse_args()

    # If file missing or no users, prompt for registration
    users = load_users()
    if args.register:
        register_user()
        sys.exit(0)

    if args.delete:
        uname = args.delete
        # If running from a terminal, ask for confirmation
        try:
            # Only prompt if stdin is interactive
            if sys.stdin and sys.stdin.isatty():
                confirm = input(f"Are you sure you want to delete user '{uname}'? This cannot be undone. (y/N): ")
                if confirm.strip().lower() != 'y':
                    print("Aborted.")
                    sys.exit(0)
        except Exception:
            # Non-interactive: proceed without prompting
            pass

        if delete_user(uname):
            print(f"User '{uname}' deleted.")
            sys.exit(0)
        else:
            print(f"User '{uname}' not found.")
            sys.exit(1)
    if args.list:
        users = load_users()
        if not users:
            print("No users found.")
            sys.exit(0)
        print("Users:")
        for u in users.keys():
            print(f" - {u}")
        sys.exit(0)

    if not users:
        print("No users found. Starting interactive registration.")
        ok = register_user()
        if not ok:
            print("Registration failed or cancelled. Exiting.")
            sys.exit(1)

    # Launch GUI unless explicitly disabled
    if not args.nogui:
        root = tk.Tk()
        app = AuthApp(root)
        root.mainloop()

    # Optional: Simulate PAM call (for testing)
    # print(pam_auth("testuser", "password123", "123456"))
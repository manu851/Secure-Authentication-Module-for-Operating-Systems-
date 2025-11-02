# 🔐 Secure Authentication Module for Operating Systems

A secure authentication module designed to integrate with operating systems (like Linux) to enhance security through **Multi-Factor Authentication (MFA)** and protection against **buffer overflows** and **trapdoors**.  
This project simulates an OS-level authentication system with both a **GUI login interface** and **command-line utilities**.

---

## 🚀 Features

- **Multi-Factor Authentication (MFA)** using:
  - Password + Time-based One-Time Password (TOTP)
  - Optional hardware keys or biometric placeholders
- **Memory Safety**: Input validation and buffer overflow protection.
- **Encrypted User Data** using AES (via `cryptography.Fernet`).
- **Key Management** through OS Keyring (fallback to local file).
- **Login Attempt Logging & Visualization** using Matplotlib.
- **Rate Limiting & Lockout** after multiple failed login attempts.
- **PAM Integration Support** (for Linux-based systems).

---

## 🧩 Project Modules

| **Module** | **Purpose** | **Role** |
|-------------|-------------|----------|
| **User Interface (UI)** | Handles user interaction for login and setup. | Captures username, password, and OTP inputs using Tkinter GUI. |
| **Core Security (CS)** | Manages authentication logic and encryption. | Uses Argon2/PBKDF2 for password hashing, OTP verification, and secure credential storage. |
| **Security Hardening (SH)** | Implements protection mechanisms. | Prevents buffer overflows, enforces input limits, and logs all authentication events. |

---

## 📂 Folder Structure

```
Secure-Authentication-Module-for-Operating-Systems/
│
├── auth_module.py              # Main authentication logic + GUI
├── utils/
│   └── keystore.py             # Key storage using OS keyring or file
│
├── secure_auth_data.json       # Encrypted user data (auto-generated)
├── auth.log                    # Login and system event logs
├── Requirements.txt            # Python dependencies
└── README.md                   # Documentation
```

---

## ⚙️ Installation & Setup

1. **Clone this repository**
   ```bash
   git clone https://github.com/manu851/Secure-Authentication-Module-for-Operating-Systems-.git
   cd Secure-Authentication-Module-for-Operating-Systems-
   ```

2. **Install dependencies**
   ```bash
   pip install -r Requirements.txt
   ```

3. **Run the GUI**
   ```bash
   python auth_module.py
   ```

---

## 🔒 Security Highlights

- Uses **Argon2** for password hashing (fallback to PBKDF2).
- Stores keys securely via the **Keyring API** or local encrypted files.
- Implements **TOTP** for secondary authentication.
- Prevents memory corruption with **portalocker** (safe file access).
- Encrypted data using **Fernet (AES)** from the `cryptography` library.

---

## 🎯 Expected Outcomes

- A working MFA-based authentication interface (GUI).
- Demonstration of buffer overflow protection.
- Secure storage and retrieval of credentials.
- Visualization of login attempts and security logs.

---

## 🧱 Technologies Used

| Component | Tool/Library |
|------------|--------------|
| GUI | Tkinter |
| Encryption | cryptography (Fernet AES) |
| MFA | pyotp |
| Hashing | argon2-cffi / hashlib |
| Secure File Locking | portalocker |
| Visualization | matplotlib |
| OS Integration | PAM (Pluggable Authentication Module) |
| Key Management | keyring |

---

## 🧩 Future Scope

- Add **passwordless authentication (FIDO2 / WebAuthn)**.
- Integrate **AI-driven anomaly detection** for login behavior.
- Extend support to **Android/iOS platforms**.
- Explore **quantum-resistant cryptographic algorithms**.

---

## 👨‍💻 Author

**Manuchinthanan M**  
B.Pharm Student | Security Enthusiast | Developer  
📧 [GitHub Profile](https://github.com/manu851)

---

## 📜 License

This project is open-source and available under the **MIT License**.

---

⭐ *If you found this useful, don’t forget to star the repository!*

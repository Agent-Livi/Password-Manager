#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Personal Password Manager  (Python edition)
Encrypt • Decrypt • Generate • Analyse • Store

Tool created by: Zeeshan Ali
Python port of the original Java version, plus:
  * per-platform backup codes
  * security-question based master-password recovery
  * edit entries, reused-password report, login lockout, hashed master
    password, hidden password input, auto-clear after reveal
Only the Python standard library is used (Python 3.8+).
"""

import base64
import getpass
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sys
import time
from abc import ABC, abstractmethod
from datetime import datetime

# ============================================================
#  SMALL HELPERS
# ============================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def shorten(s, max_len):
    return s if len(s) <= max_len else s[:max_len - 2] + ".."


def ask(prompt=""):
    return input(prompt).strip()


def ask_secret(prompt=""):
    """Read a secret without echoing it to the screen."""
    return getpass.getpass(prompt).strip()


def clear_screen():
    try:
        os.system("cls" if os.name == "nt" else "clear")
    except Exception:
        pass


# ============================================================
#  INTERFACES
# ============================================================
class Manageable(ABC):
    @abstractmethod
    def display(self):
        ...

    @abstractmethod
    def get_summary(self):
        ...


class Encryptable(ABC):
    @abstractmethod
    def encrypt(self, text, key):
        ...

    @abstractmethod
    def decrypt(self, text, key):
        ...


# ============================================================
#  INPUT VALIDATOR
# ============================================================
class InputValidator:
    _EMAIL = re.compile(r"[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

    @staticmethod
    def is_non_blank(s):
        return s is not None and s.strip() != ""

    @staticmethod
    def is_valid_email(email):
        if not InputValidator.is_non_blank(email):
            return False
        return InputValidator._EMAIL.fullmatch(email.strip()) is not None

    @staticmethod
    def is_valid_master_password(pwd):
        return pwd is not None and len(pwd) >= 6

    @staticmethod
    def is_int_in_range(s, lo, hi):
        try:
            return lo <= int(s.strip()) <= hi
        except (ValueError, AttributeError):
            return False

    @staticmethod
    def email_error(email):
        if not InputValidator.is_non_blank(email):
            return "    Email cannot be empty."
        if "@" not in email:
            return "    Email must contain '@' (e.g. user@gmail.com)."
        if email.index("@") == 0:
            return "    Missing username before '@'."
        if "." not in email:
            return "    Email must contain a domain with '.' (e.g. .com)."
        parts = email.split("@")
        if len(parts) != 2 or not parts[1].strip():
            return "    Missing domain after '@'."
        return "   Invalid email format. Use: user@example.com"



# ============================================================
#  HASHING  (master password + security answers)
# ============================================================
class Hasher:
    ITERATIONS = 150_000

    @staticmethod
    def hash(text):
        salt = os.urandom(16)
        dk = hashlib.pbkdf2_hmac("sha256", text.encode("utf-8"), salt, Hasher.ITERATIONS)
        return "pbkdf2${}${}${}".format(
            Hasher.ITERATIONS,
            base64.b64encode(salt).decode(),
            base64.b64encode(dk).decode(),
        )

    @staticmethod
    def verify(text, stored):
        try:
            scheme, iters, salt_b64, dk_b64 = stored.split("$")
            if scheme != "pbkdf2":
                return False
            test = hashlib.pbkdf2_hmac(
                "sha256", text.encode("utf-8"), base64.b64decode(salt_b64), int(iters)
            )
            return hmac.compare_digest(test, base64.b64decode(dk_b64))
        except Exception:
            return False


# ============================================================
#  FILE ENCRYPTION LAYER  (XOR + SHA-256 key + Base64)
# ============================================================
class FileEncryption:
    FILE_KEY = "P@ssW0rd_V@ult_S3cr3t_K3y_2025!"

    @staticmethod
    def _key_bytes():
        return hashlib.sha256(FileEncryption.FILE_KEY.encode("utf-8")).digest()

    @staticmethod
    def _xor(data):
        key = FileEncryption._key_bytes()
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

    @staticmethod
    def encrypt_data(plaintext):
        try:
            return base64.b64encode(FileEncryption._xor(plaintext.encode("utf-8"))).decode("ascii")
        except Exception:
            return plaintext

    @staticmethod
    def decrypt_data(ciphertext):
        try:
            decoded = base64.b64decode(ciphertext.strip(), validate=True)
            return FileEncryption._xor(decoded).decode("utf-8")
        except Exception:
            return ciphertext


# ============================================================
#  CIPHER ENGINE  (Caesar + Base64)
# ============================================================
_DIGITS = "0123456789"


def _is_ascii_letter(c):
    return c.isascii() and c.isalpha()


class CipherEngine(Encryptable):
    SHIFT_KEY = 7

    def encrypt(self, text, key):
        out = []
        for c in text:
            if _is_ascii_letter(c):
                base = ord("A") if c.isupper() else ord("a")
                out.append(chr((ord(c) - base + key) % 26 + base))
            elif c in _DIGITS:
                out.append(chr((ord(c) - 48 + key) % 10 + 48))
            else:
                out.append(c)
        return base64.b64encode("".join(out).encode("utf-8")).decode("ascii")

    def decrypt(self, text, key):
        try:
            decoded = base64.b64decode(text, validate=True).decode("utf-8")
            out = []
            for c in decoded:
                if _is_ascii_letter(c):
                    base = ord("A") if c.isupper() else ord("a")
                    out.append(chr((ord(c) - base - key + 26) % 26 + base))
                elif c in _DIGITS:
                    out.append(chr((ord(c) - 48 - key + 10) % 10 + 48))
                else:
                    out.append(c)
            return "".join(out)
        except Exception:
            return "[DECRYPT ERROR]"

    @staticmethod
    def default_key():
        return CipherEngine.SHIFT_KEY


def apply_caesar_only(text, key, reverse):
    out = []
    for c in text:
        if _is_ascii_letter(c):
            base = ord("A") if c.isupper() else ord("a")
            shift = (26 - key) if reverse else key
            out.append(chr((ord(c) - base + shift) % 26 + base))
        elif c in _DIGITS:
            shift = (10 - key % 10) if reverse else (key % 10)
            out.append(chr((ord(c) - 48 + shift) % 10 + 48))
        else:
            out.append(c)
    return "".join(out)


# ============================================================
#  PASSWORD STRENGTH CHECKER
# ============================================================
class PasswordStrengthChecker:
    _SPECIAL = re.compile(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?]")

    @staticmethod
    def score(password):
        s = 0
        if len(password) >= 8:
            s += 1
        if len(password) >= 12:
            s += 1
        if re.search(r"[A-Z]", password):
            s += 1
        if re.search(r"[a-z]", password):
            s += 1
        if re.search(r"\d", password):
            s += 1
        if PasswordStrengthChecker._SPECIAL.search(password):
            s += 1
        return s

    @staticmethod
    def check(password):
        score = 0
        tips = []
        if len(password) >= 8:
            score += 1
        else:
            tips.append("  • At least 8 characters needed")
        if len(password) >= 12:
            score += 1
        elif len(password) >= 8:
            tips.append("  • Use 12+ chars for extra strength")
        if re.search(r"[A-Z]", password):
            score += 1
        else:
            tips.append("  • Add uppercase letters (A-Z)")
        if re.search(r"[a-z]", password):
            score += 1
        else:
            tips.append("  • Add lowercase letters (a-z)")
        if re.search(r"\d", password):
            score += 1
        else:
            tips.append("  • Add numbers (0-9)")
        if PasswordStrengthChecker._SPECIAL.search(password):
            score += 1
        else:
            tips.append("  • Add special characters (!@#$%^&*)")

        bar = "[" + "█" * score + "░" * (6 - score) + "]"
        label = PasswordStrengthChecker._label(score)
        r = []
        r.append("\n")
        r.append("  ╔---------------------------------------\n")
        r.append("  ║   PASSWORD STRENGTH ANALYSIS          \n")
        r.append("  ╠---------------------------------------\n")
        r.append(f"  ║  Strength  : {label:<29} \n")
        r.append(f"  ║  Score     : {score} / 6 {'':<24} \n")
        r.append(f"  ║  Meter     : {bar:<29} \n")
        r.append("  ╠--------------------------------------------\n")
        if not tips:
            r.append("  ║   Perfect! No improvements needed.   \n")
        else:
            r.append("  ║   Suggestions:                        \n")
            for t in tips:
                r.append(f"  ║  {t:<43} \n")
        r.append("  ╚---------------------------------------------\n")
        return "".join(r)

    @staticmethod
    def _label(score):
        if score <= 1:
            return "🔴 VERY WEAK"
        if score == 2:
            return "🟠 WEAK"
        if score == 3:
            return "🟡 FAIR"
        if score == 4:
            return "🟢 GOOD"
        if score == 5:
            return "🔵 STRONG"
        return "⭐ EXCELLENT"


# ============================================================
#  PASSWORD GENERATOR
# ============================================================
class PasswordGenerator:
    UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    LOWER = "abcdefghijklmnopqrstuvwxyz"
    DIGITS = "0123456789"
    SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?"

    @staticmethod
    def generate(length, use_upper, use_lower, use_digits, use_symbols):
        rnd = secrets.SystemRandom()
        pool = ""
        mandatory = []
        for enabled, chars in ((use_upper, PasswordGenerator.UPPER),
                               (use_lower, PasswordGenerator.LOWER),
                               (use_digits, PasswordGenerator.DIGITS),
                               (use_symbols, PasswordGenerator.SYMBOLS)):
            if enabled:
                pool += chars
                mandatory.append(rnd.choice(chars))
        if not pool:
            pool = PasswordGenerator.LOWER + PasswordGenerator.DIGITS
        pwd = list(mandatory)
        while len(pwd) < length:
            pwd.append(rnd.choice(pool))
        rnd.shuffle(pwd)
        return "".join(pwd)


# ============================================================
#  TEXT CASE CONVERTER
# ============================================================
class TextCaseConverter:
    @staticmethod
    def convert(text, mode):
        if mode == 1:
            return text.upper()
        if mode == 2:
            return text.lower()
        if mode == 3:
            return " ".join(w[:1].upper() + w[1:] for w in text.lower().split())
        if mode == 4:
            words = re.split(r"[\s_\-]+", text.strip())
            return words[0].lower() + "".join(
                w[:1].upper() + w[1:].lower() for w in words[1:] if w
            )
        if mode == 5:
            return re.sub(r"[\s\-]+", "_", text.strip()).lower()
        if mode == 6:
            return re.sub(r"[\s_]+", "-", text.strip()).lower()
        if mode == 7:
            return text[::-1]
        return text


# ============================================================
#  PASSWORD LEAK CHECKER
# ============================================================
class PasswordLeakChecker:
    COMMON_PASSWORDS = {
        "password", "123456", "123456789", "qwerty", "abc123", "111111", "password1",
        "iloveyou", "admin", "welcome", "monkey", "dragon", "master", "letmein",
        "login", "hello", "sunshine", "princess", "football", "shadow", "superman",
        "michael", "batman", "trustno1", "1234", "12345", "pass", "test", "guest", "root",
    }

    @staticmethod
    def check(password):
        print("\n")
        print("  ╔--------------------------------------")
        print("  ║     LEAK / COMMON PASSWORD CHECK     ")
        print("  ╠---------------------------- ---------")
        is_common = password.lower() in PasswordLeakChecker.COMMON_PASSWORDS
        all_same = len(set(password)) == 1
        is_seq = PasswordLeakChecker._is_sequential(password)
        if is_common:
            print("  ║     DANGER: This is a very common         ")
            print("  ║     password — likely already leaked!     ")
        elif all_same:
            print("  ║     DANGER: All characters are the same!  ")
            print("  ║     e.g. 'aaaaaaa' — extremely weak!      ")
        elif is_seq:
            print("  ║     WARNING: Sequential pattern found!   ")
            print("  ║     e.g. '123456' or 'abcdef'             ")
        else:
            print("  ║     Not found in common password list.    ")
            print("  ║     Still use a unique strong password!   ")
        print("  ╚-----------------------------------------\n")

    @staticmethod
    def _is_sequential(password):
        if len(password) < 4:
            return False
        ascending = descending = True
        for i in range(len(password) - 1):
            if ord(password[i + 1]) - ord(password[i]) != 1:
                ascending = False
            if ord(password[i]) - ord(password[i + 1]) != 1:
                descending = False
        return ascending or descending


# ============================================================
#  VAULT ENTRIES
# ============================================================
class VaultEntry(Manageable, ABC):
    def __init__(self, title, username, created_at=None):
        self.title = title
        self.username = username
        self.created_at = created_at or datetime.now().strftime("%a %b %d %H:%M:%S %Y")

    @abstractmethod
    def get_type(self):
        ...

    @abstractmethod
    def get_masked_secret(self):
        ...


_cipher = CipherEngine()


class PasswordEntry(VaultEntry):
    def __init__(self, title, username, raw_password, created_at=None):
        super().__init__(title, username, created_at)
        self.encrypted_password = _cipher.encrypt(raw_password, CipherEngine.default_key())
        # each item: {"code": <caesar+base64 encrypted>, "used": bool}
        self.backup_codes = []

    @classmethod
    def from_storage(cls, title, username, encrypted_pwd, created_at, backup_codes=None):
        pe = cls(title, username, "", created_at)
        pe.encrypted_password = encrypted_pwd
        pe.backup_codes = backup_codes or []
        return pe

    # ── password ──────────────────────────────────────────
    def get_decrypted_password(self):
        return _cipher.decrypt(self.encrypted_password, CipherEngine.default_key())

    def set_password(self, raw):
        self.encrypted_password = _cipher.encrypt(raw, CipherEngine.default_key())

    # ── backup codes ──────────────────────────────────────
    def add_backup_codes(self, codes):
        existing = {self._dec(c["code"]) for c in self.backup_codes}
        added = 0
        for code in codes:
            code = code.strip()
            if code and code not in existing:
                self.backup_codes.append(
                    {"code": _cipher.encrypt(code, CipherEngine.default_key()), "used": False}
                )
                existing.add(code)
                added += 1
        return added

    def get_backup_codes(self):
        return [(self._dec(c["code"]), bool(c["used"])) for c in self.backup_codes]

    def unused_backup_count(self):
        return sum(1 for c in self.backup_codes if not c["used"])

    def mark_backup_used(self, i):
        if 0 <= i < len(self.backup_codes):
            self.backup_codes[i]["used"] = True
            return True
        return False

    def delete_backup_code(self, i):
        if 0 <= i < len(self.backup_codes):
            del self.backup_codes[i]
            return True
        return False

    def clear_backup_codes(self):
        self.backup_codes.clear()

    @staticmethod
    def _dec(enc):
        return _cipher.decrypt(enc, CipherEngine.default_key())

    def _backup_text(self):
        if not self.backup_codes:
            return "none saved"
        return f"{self.unused_backup_count()} unused / {len(self.backup_codes)} total"

    # ── VaultEntry API ────────────────────────────────────
    def get_type(self):
        return "PASSWORD"

    def get_masked_secret(self):
        raw = self.get_decrypted_password()
        if len(raw) <= 2:
            return "**"
        return raw[0] + "*" * (len(raw) - 2) + raw[-1]

    def display(self):
        print("\n")
        print("  ╔--------------------------------------------")
        print(f"  ║  [PASSWORD]  {shorten(self.title, 26):<26}║ ")
        print("  ╠--------------------------------------------")
        print(f"  ║  Username  : {shorten(self.username, 30):<30} ")
        print(f"  ║  Password  : {shorten(self.get_masked_secret(), 30):<30} ")
        print(f"  ║  Backup    : {self._backup_text():<30} ")
        print(f"  ║  Saved on  : {shorten(self.created_at[:24], 30):<30} ")
        print("  ╚--------------------------------------------")

    def get_summary(self):
        return "🔑 [PASSWORD] {:<18} | User: {}".format(
            shorten(self.title, 18), shorten(self.username, 30)
        )


class NoteEntry(VaultEntry):
    def __init__(self, title, note_content, created_at=None):
        super().__init__(title, "N/A", created_at)
        self.note_content = note_content

    def get_type(self):
        return "NOTE"

    def get_masked_secret(self):
        if len(self.note_content) <= 10:
            return "**hidden**"
        return self.note_content[:6] + "..."

    def display(self):
        print("\n")
        print("  ╔-----------------------------------------")
        print(f"  ║   [SECURE NOTE]  {shorten(self.title, 23):<23}║")
        print("  ╠-----------------------------------------")
        print(f"  ║  Content  : {shorten(self.note_content, 30):<30} ")
        print(f"  ║  Saved on : {shorten(self.created_at[:24], 30):<30} ")
        print("  ╚------------------------------------------")

    def get_summary(self):
        return "📝 [NOTE]     {:<23} | Preview: {}".format(
            shorten(self.title, 23), self.get_masked_secret()
        )


# ============================================================
#  USER
# ============================================================
class User:
    MAX_LOGIN_FAILS = 5
    LOGIN_LOCK_SECS = 60
    MAX_RECOVERY_FAILS = 3
    RECOVERY_LOCK_SECS = 300

    def __init__(self, name, email, password_hash):
        self.name = name
        self.email = email
        self.password_hash = password_hash
        self.vault = []
        self.security = []          # [{"q": question, "a": hash_of_normalised_answer}]
        self.failed_logins = 0
        self.lock_until = 0.0
        self.failed_recovery = 0
        self.recovery_lock_until = 0.0

    @classmethod
    def create(cls, name, email, raw_password):
        return cls(name, email, Hasher.hash(raw_password))

    # ── master password ───────────────────────────────────
    def check_password(self, pwd):
        return Hasher.verify(pwd, self.password_hash)

    def change_master_password(self, new_pwd):
        self.password_hash = Hasher.hash(new_pwd)

    # ── security questions ────────────────────────────────
    def has_security(self):
        return len(self.security) > 0

    def check_security_answers(self, answers):
        if len(answers) != len(self.security):
            return False
        ok = True
        for item, ans in zip(self.security, answers):
            # check every answer (no early exit) so timing doesn't leak which one was wrong
            if not Hasher.verify(SecurityQuestions.normalize(ans), item["a"]):
                ok = False
        return ok

    # ── lockouts ──────────────────────────────────────────
    @staticmethod
    def _remaining(until):
        return max(0, math.ceil(until - time.time()))

    def login_lock_remaining(self):
        return self._remaining(self.lock_until)

    def recovery_lock_remaining(self):
        return self._remaining(self.recovery_lock_until)

    def register_login_failure(self):
        self.failed_logins += 1
        if self.failed_logins >= self.MAX_LOGIN_FAILS:
            self.lock_until = time.time() + self.LOGIN_LOCK_SECS
            self.failed_logins = 0
            return True
        return False

    def register_login_success(self):
        self.failed_logins = 0
        self.lock_until = 0.0

    def register_recovery_failure(self):
        self.failed_recovery += 1
        if self.failed_recovery >= self.MAX_RECOVERY_FAILS:
            self.recovery_lock_until = time.time() + self.RECOVERY_LOCK_SECS
            self.failed_recovery = 0
            return True
        return False

    def register_recovery_success(self):
        self.failed_recovery = 0
        self.recovery_lock_until = 0.0

    # ── vault operations ──────────────────────────────────
    def clear_vault(self):
        self.vault.clear()

    def add_entry(self, entry):
        self.vault.append(entry)
        print("  Entry saved (encrypted): " + entry.title)

    def delete_entry(self, i):
        if i < 0 or i >= len(self.vault):
            return False
        print("  🗑️  Deleted: " + self.vault[i].title)
        del self.vault[i]
        return True

    def list_vault(self):
        if not self.vault:
            print("    Vault is empty.")
            return
        n = len(self.vault)
        print()
        print("  ╔----------------------------------------------------------------")
        print(f"  ║     YOUR VAULT  —  {n} {'entry' if n == 1 else 'entries':<42}║")
        print("  ╠---------------------------------------------------------------- ")
        for i, e in enumerate(self.vault, 1):
            print(f"  ║  [{i:>2}]  {shorten(e.get_summary(), 56):<56}║")
        print("  ╚--------------------------------------\n")

    def view_entry(self, i):
        if i < 0 or i >= len(self.vault):
            print("   Invalid index.")
            return
        self.vault[i].display()

    def reveal_entry(self, i):
        if i < 0 or i >= len(self.vault):
            print("   Invalid index.")
            return
        e = self.vault[i]
        print("  ╔-------------------------")
        print("  ║     DECRYPTED ENTRY     ")
        print("  ╠-------------------------")
        if isinstance(e, PasswordEntry):
            print(f"  ║  Title    : {shorten(e.title, 30):<30} ")
            print(f"  ║  Username : {shorten(e.username, 30):<30} ")
            print(f"  ║  Password : {e.get_decrypted_password()}")
            print(f"  ║  Saved on : {shorten(e.created_at[:24], 30):<30} ")
        else:
            print(f"  ║  Title    : {shorten(e.title, 30):<30} ")
            print(f"  ║  Content  : {e.note_content}")
            print(f"  ║  Saved on : {shorten(e.created_at[:24], 30):<30} ")
        print("  ╚------------------------\n")

    def search_vault(self, kw):
        print(f"\n  🔍 Results for: \"{kw}\"")
        print("--─────────────────────────────")
        found = False
        k = kw.lower()
        for i, e in enumerate(self.vault, 1):
            if k in e.title.lower() or k in e.username.lower():
                print(f"  [{i:>2}]  {e.get_summary()}")
                found = True
        if not found:
            print("  No matching entries found.")
        print()


# ============================================================
#  SECURITY QUESTIONS  (master-password recovery)
# ============================================================
class SecurityQuestions:
    QUESTION_BANK = [
        "What was the name of your first school?",
        "What was the name of your first pet?",
        "In which city were you born?",
        "What was your childhood nickname?",
        "What is the name of your best childhood friend?",
        "What was the brand of your first phone?",
        "What is the name of the street you grew up on?",
        "What is the name of your favourite teacher?",
        "What was the first game you ever played?",
        "What is your grandfather's first name?",
    ]

    @staticmethod
    def normalize(answer):
        return " ".join(answer.lower().split())

    @staticmethod
    def build(triples):
        """GUI helper: [(question, answer, confirm)] -> (list_to_store, error)."""
        out, seen = [], set()
        for q, a, c in triples:
            n = SecurityQuestions.normalize
            if len(q.strip()) < 8:
                return None, "Each question needs at least 8 characters."
            if q.strip().lower() in seen:
                return None, "Please choose 3 different questions."
            seen.add(q.strip().lower())
            if len(n(a)) < 2:
                return None, "Each answer needs at least 2 characters."
            if n(a) != n(c):
                return None, "An answer doesn't match its confirmation."
            out.append({"q": q.strip(), "a": Hasher.hash(n(a))})
        return out, None

    @staticmethod
    def setup(count=3):
        """Interactively collect `count` questions + answers. Returns the list to store."""
        bank = SecurityQuestions.QUESTION_BANK
        custom_no = len(bank) + 1
        print("\n  ╔-----------------------------------------------")
        print("  ║   SECURITY QUESTIONS  (for password recovery)  ")
        print("  ╚-----------------------------------------------")
        print(f"  Pick {count} questions. If you ever forget your master password,")
        print("  you must answer ALL of them correctly to reset it.")
        print("  Tip: choose answers only you know — not guessable from social media.")
        chosen = []
        used = set()
        for n in range(1, count + 1):
            print(f"\n  Question {n} of {count}")
            for i, q in enumerate(bank, 1):
                print(f"   {i:>2}. {q}")
            print(f"   {custom_no:>2}. Write my own question")
            while True:
                c = ask("  Choose question number: ")
                if not InputValidator.is_int_in_range(c, 1, custom_no):
                    print(f"  Enter a number between 1 and {custom_no}.")
                    continue
                c = int(c)
                if c == custom_no:
                    q = ask("  Your question: ")
                    if len(q) < 8:
                        print("  Question too short (min 8 characters).")
                        continue
                    if q.lower() in [x["q"].lower() for x in chosen]:
                        print("  You already used that question.")
                        continue
                else:
                    if c in used:
                        print("  You already picked that question. Choose another.")
                        continue
                    used.add(c)
                    q = bank[c - 1]
                break
            print(f"  → {q}")
            while True:
                a1 = ask_secret("  Answer         : ")
                if len(SecurityQuestions.normalize(a1)) < 2:
                    print("  Answer too short.")
                    continue
                a2 = ask_secret("  Confirm answer : ")
                if SecurityQuestions.normalize(a1) != SecurityQuestions.normalize(a2):
                    print("  Answers don't match. Try again.")
                    continue
                break
            chosen.append({"q": q, "a": Hasher.hash(SecurityQuestions.normalize(a1))})
        print("\n  Recovery questions saved. (Answers are not case-sensitive.)\n")
        return chosen


# ============================================================
#  STORAGE MANAGER  (encrypted vault.dat, JSON inside)
# ============================================================
class StorageManager:
    DATA_DIR = os.path.join(BASE_DIR, "vault_data")
    VAULT_FILE = os.path.join(DATA_DIR, "vault.dat")

    @staticmethod
    def save_users(users):
        try:
            payload = json.dumps([StorageManager._user_to_dict(u) for u in users],
                                 ensure_ascii=False)
            encrypted = FileEncryption.encrypt_data(payload)
            os.makedirs(os.path.dirname(StorageManager.VAULT_FILE), exist_ok=True)
            tmp = StorageManager.VAULT_FILE + ".tmp"
            with open(tmp, "w", encoding="ascii") as f:
                f.write(encrypted)
            os.replace(tmp, StorageManager.VAULT_FILE)
        except OSError as e:
            print("   Warning: Could not save data. " + str(e))

    @staticmethod
    def load_users():
        """Returns (users, migrated_flag)."""
        users = []
        migrated = False
        path = StorageManager.VAULT_FILE
        if not os.path.exists(path):
            return users, migrated
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = f.read().strip()
            if not raw:
                return users, migrated
            content = FileEncryption.decrypt_data(raw).strip()
            if not content.startswith("["):
                content = raw
            data = json.loads(content, strict=False)
            for d in data:
                u, m = StorageManager._dict_to_user(d)
                if u is not None:
                    users.append(u)
                    migrated = migrated or m
        except (OSError, ValueError):
            backup = path + ".corrupt-" + datetime.now().strftime("%Y%m%d-%H%M%S")
            try:
                os.replace(path, backup)
                print(f"   Warning: Vault file could not be read. Saved a copy as {os.path.basename(backup)}.")
            except OSError:
                print("   Warning: Could not load saved data. Starting fresh.")
            return [], False
        return users, migrated

    # ── serialisation helpers ─────────────────────────────
    @staticmethod
    def _user_to_dict(u):
        return {
            "name": u.name,
            "email": u.email,
            "passwordHash": u.password_hash,
            "security": u.security,
            "failedLogins": u.failed_logins,
            "lockUntil": u.lock_until,
            "failedRecovery": u.failed_recovery,
            "recoveryLockUntil": u.recovery_lock_until,
            "vault": [StorageManager._entry_to_dict(e) for e in u.vault],
        }

    @staticmethod
    def _entry_to_dict(e):
        d = {"type": e.get_type(), "title": e.title, "username": e.username,
             "createdAt": e.created_at}
        if isinstance(e, PasswordEntry):
            d["encryptedPassword"] = e.encrypted_password
            d["backupCodes"] = e.backup_codes
        else:
            d["noteContent"] = e.note_content
        return d

    @staticmethod
    def _dict_to_user(d):
        try:
            name, email = d["name"], d["email"]
            migrated = False
            if d.get("passwordHash"):
                pw_hash = d["passwordHash"]
            elif "masterPassword" in d:
                # vault written by the Java version: plain-text master password -> hash it
                pw_hash = Hasher.hash(d["masterPassword"])
                migrated = True
            else:
                return None, False
            u = User(name, email, pw_hash)
            u.security = [s for s in d.get("security", []) if "q" in s and "a" in s]
            u.failed_logins = int(d.get("failedLogins", 0))
            u.lock_until = float(d.get("lockUntil", 0))
            u.failed_recovery = int(d.get("failedRecovery", 0))
            u.recovery_lock_until = float(d.get("recoveryLockUntil", 0))
            for ed in d.get("vault", []):
                e = StorageManager._dict_to_entry(ed)
                if e is not None:
                    u.vault.append(e)
            return u, migrated
        except (KeyError, TypeError, ValueError):
            return None, False

    @staticmethod
    def _dict_to_entry(d):
        try:
            t, title = d.get("type"), d.get("title")
            if t is None or title is None:
                return None
            if t == "PASSWORD":
                codes = [{"code": c["code"], "used": bool(c.get("used", False))}
                         for c in d.get("backupCodes", []) if "code" in c]
                return PasswordEntry.from_storage(
                    title, d.get("username", ""), d.get("encryptedPassword", ""),
                    d.get("createdAt", ""), codes)
            if t == "NOTE":
                return NoteEntry(title, d.get("noteContent", ""), d.get("createdAt", ""))
        except (TypeError, AttributeError):
            pass
        return None


# ============================================================
#  VAULT STATS REPORT
# ============================================================
class VaultStatsReport:
    @staticmethod
    def print_report(vault):
        passwords = notes = weak = fair = good = strong = 0
        weak_titles = []
        by_password = {}
        no_codes = []
        low_codes = []
        for e in vault:
            if isinstance(e, PasswordEntry):
                passwords += 1
                pw = e.get_decrypted_password()
                score = PasswordStrengthChecker.score(pw)
                if score <= 2:
                    weak += 1
                    weak_titles.append(e.title)
                elif score == 3:
                    fair += 1
                elif score == 4:
                    good += 1
                else:
                    strong += 1
                by_password.setdefault(pw, []).append(e.title)
                if not e.backup_codes:
                    no_codes.append(e.title)
                elif e.unused_backup_count() <= 2:
                    low_codes.append(f"{e.title} ({e.unused_backup_count()} left)")
            else:
                notes += 1
        total = passwords + notes
        print("\n")
        print("  ╔-----------------------------------")
        print("  ║    VAULT STATISTICS REPORT        ")
        print("  ╠-----------------------------------")
        print(f"  ║  Total Entries    : {total:<23} ")
        print(f"  ║  Passwords        : {passwords:<23} ")
        print(f"  ║  Secure Notes     : {notes:<23} ")
        print("  ╠--------------------------------------------")
        print("\n")
        print("  ║   PASSWORD HEALTH BREAKDOWN       ")
        print("  ╠--------------------------------- \n")
        print(f"  ║  ⭐ Strong / Excellent : {strong:<17} ")
        print(f"  ║  🟢 Good               : {good:<17} ")
        print(f"  ║  🟡 Fair               : {fair:<17} ")
        print(f"  ║  🔴 Weak / Very Weak   : {weak:<17} ")
        if weak_titles:
            print("\n")
            print("  ║             Weak Password Entries:          ")
            for t in weak_titles:
                print(f"  ║    • {t:<37} ")
        reused = [titles for titles in by_password.values() if len(titles) > 1]
        if reused:
            print("\n")
            print("  ║        ♻️  Reused Passwords (change these!):  ")
            for titles in reused:
                print(f"  ║    • {shorten(' = '.join(titles), 37):<37} ")
        if no_codes or low_codes:
            print("\n")
            print("  ║        🛡️  Backup Code Coverage:             ")
            for t in no_codes:
                print(f"  ║    • {shorten(t + ': no backup codes saved', 37):<37} ")
            for t in low_codes:
                print(f"  ║    • {shorten(t + ' — running low', 37):<37} ")
        print("  ╚--------------------------- -------\n")


# ============================================================
#  AUTH MANAGER
# ============================================================
class AuthManager:
    def __init__(self):
        self.users, migrated = StorageManager.load_users()
        if not self.users:
            self._seed_demo_data()
            StorageManager.save_users(self.users)
        elif migrated:
            StorageManager.save_users(self.users)
            print("  Older vault format detected — master passwords are now stored hashed.")
        print(f"  Vault data loaded. ({len(self.users)} account(s) found)")

    def _seed_demo_data(self):
        z = User.create("Zeeshan Ali", "zeeshan@gmail.com", "zeeshan7822")
        z.vault.append(PasswordEntry("Gmail", "zeeshanplus7822@gmail.com", "7822@Pass99"))
        z.vault.append(PasswordEntry("Facebook", "zeeshan_ali", "FbSecret#2025"))
        z.vault.append(PasswordEntry("GitHub", "zeeshan-ultra", "Git$Hub77!"))
        z.vault.append(PasswordEntry("Instagram", "orewa_zeeshan", "player456"))
        z.vault[0].add_backup_codes(["4821 9937", "1573 0286", "9042 7715"])      # demo codes
        z.vault[2].add_backup_codes(["a1b2c-d3e4f", "g5h6i-j7k8l"])                 # demo codes
        z.vault.append(NoteEntry("Bank PIN", "HBL ATM PIN: 7822 | MCB: 3391"))
        z.vault.append(NoteEntry("WiFi Password", "Home WiFi: ZeeshanNet | Pass: Zeeshan#Home1"))
        self.users.append(z)

        h = User.create("Muhammad Hassan", "hassan@gmail.com", "hassan123")
        h.vault.append(PasswordEntry("Instagram", "hassan_official", "Insta!2025"))
        h.vault.append(PasswordEntry("LinkedIn", "hassan@demo.com", "Link3d!nPro"))
        h.vault.append(NoteEntry("Server Keys", "AWS Key: AKIA****XYZ | Secret: s3cr3t!Key"))
        self.users.append(h)

    def persist(self):
        StorageManager.save_users(self.users)

    def find_user(self, email):
        for u in self.users:
            if u.email.lower() == email.lower():
                return u
        return None

    # ── sign up ───────────────────────────────────────────
    def signup(self):
        print("  ╔-----------------------")
        print("  ║     CREATE ACCOUNT     ")
        print("  ╚- ----------------------")
        while True:
            name = ask("  Full Name : ")
            if InputValidator.is_non_blank(name):
                break
            print("  Name cannot be empty.")
        while True:
            email = ask("  Email : ")
            if not InputValidator.is_valid_email(email):
                print(InputValidator.email_error(email))
                continue
            if self.find_user(email):
                print("  Email already registered.\n")
                continue
            break
        while True:
            pwd = ask_secret("  Master Password : ")
            if not InputValidator.is_valid_master_password(pwd):
                print("  Password too short — minimum 6 characters required.")
                continue
            if pwd != ask_secret("  Confirm Password : "):
                print("  Passwords don't match. Try again.")
                continue
            break
        print(PasswordStrengthChecker.check(pwd))
        u = User.create(name, email, pwd)
        u.security = SecurityQuestions.setup()
        self.users.append(u)
        self.persist()
        print(f"  Account created! Welcome, {name}!\n")
        return u

    # ── log in ────────────────────────────────────────────
    def login(self):
        print("  ╔----------------------")
        print("  ║        LOG IN        ")
        print("  ╚----------------------")
        while True:
            email = ask("  Email : ")
            if InputValidator.is_valid_email(email):
                break
            print(InputValidator.email_error(email))
        u = self.find_user(email)
        if u is not None and u.login_lock_remaining() > 0:
            print(f"  Too many failed attempts. Try again in {u.login_lock_remaining()} seconds.\n")
            return None
        pwd = ask_secret("  Master Password : ")
        if u is not None and u.check_password(pwd):
            u.register_login_success()
            self.persist()
            print(f"  Welcome back, {u.name}!\n")
            return u
        if u is not None:
            if u.register_login_failure():
                print(f"  Too many failed attempts — login locked for {User.LOGIN_LOCK_SECS} seconds.")
            self.persist()
        print("  Invalid credentials. Check email and password.")
        print("  Forgot your master password? Choose option 3 from the menu.\n")
        return None

    # ── forgot password (security questions) ──────────────
    def recover_password(self):
        print("  ╔--------------------------------")
        print("  ║    FORGOT MASTER PASSWORD       ")
        print("  ╚--------------------------------")
        while True:
            email = ask("  Account Email : ")
            if InputValidator.is_valid_email(email):
                break
            print(InputValidator.email_error(email))
        u = self.find_user(email)
        if u is None or not u.has_security():
            print("  Recovery is not available for this email")
            print("  (no such account, or recovery questions were never set).\n")
            return
        if u.recovery_lock_remaining() > 0:
            mins = math.ceil(u.recovery_lock_remaining() / 60)
            print(f"  Recovery is temporarily locked. Try again in about {mins} minute(s).\n")
            return
        print("\n  Answer all your security questions (not case-sensitive):\n")
        answers = []
        for i, item in enumerate(u.security, 1):
            print(f"  Q{i}. {item['q']}")
            answers.append(ask_secret("      Answer : "))
        if not u.check_security_answers(answers):
            locked = u.register_recovery_failure()
            self.persist()
            if locked:
                print(f"\n  Too many wrong attempts — recovery locked for {User.RECOVERY_LOCK_SECS // 60} minutes.\n")
            else:
                left = User.MAX_RECOVERY_FAILS - u.failed_recovery
                print(f"\n  One or more answers are wrong. {left} attempt(s) left.\n")
            return
        print("\n  Answers verified. Set a new master password.\n")
        while True:
            new_pwd = ask_secret("  New Master Password : ")
            if not InputValidator.is_valid_master_password(new_pwd):
                print("  Password too short — minimum 6 characters.")
                continue
            if new_pwd != ask_secret("  Confirm New Password : "):
                print("  Passwords don't match. Try again.")
                continue
            break
        print(PasswordStrengthChecker.check(new_pwd))
        u.change_master_password(new_pwd)
        u.register_recovery_success()
        u.register_login_success()
        self.persist()
        print("  Master password reset! Your vault data is untouched. Please log in.\n")

    # ── non-interactive helpers (used by the GUI versions) ──
    def try_login(self, email, pwd):
        u = self.find_user(email)
        if u is not None and u.login_lock_remaining() > 0:
            return None, f"Too many failed attempts. Try again in {u.login_lock_remaining()} seconds."
        if u is not None and u.check_password(pwd):
            u.register_login_success()
            self.persist()
            return u, None
        msg = "Invalid email or master password."
        if u is not None:
            if u.register_login_failure():
                msg = f"Too many failed attempts — login locked for {User.LOGIN_LOCK_SECS} seconds."
            self.persist()
        return None, msg

    def try_signup(self, name, email, pwd, pwd2, security):
        if not InputValidator.is_non_blank(name):
            return None, "Name cannot be empty."
        if not InputValidator.is_valid_email(email):
            return None, InputValidator.email_error(email).strip()
        if self.find_user(email):
            return None, "Email already registered."
        if not InputValidator.is_valid_master_password(pwd):
            return None, "Master password must be at least 6 characters."
        if pwd != pwd2:
            return None, "Passwords don't match."
        u = User.create(name.strip(), email.strip(), pwd)
        u.security = security
        self.users.append(u)
        self.persist()
        return u, None

    def recovery_questions(self, email):
        u = self.find_user(email)
        if u is None or not u.has_security():
            return None, "Recovery is not available for this email (no account, or no recovery questions set)."
        if u.recovery_lock_remaining() > 0:
            return None, f"Recovery is locked. Try again in about {math.ceil(u.recovery_lock_remaining() / 60)} minute(s)."
        return [s["q"] for s in u.security], None

    def try_recover(self, email, answers, new_pwd, new_pwd2):
        """Returns None on success, otherwise an error message."""
        u = self.find_user(email)
        if u is None or not u.has_security():
            return "Recovery is not available."
        if u.recovery_lock_remaining() > 0:
            return "Recovery is locked for now."
        if not InputValidator.is_valid_master_password(new_pwd):
            return "New password must be at least 6 characters."
        if new_pwd != new_pwd2:
            return "Passwords don't match."
        if not u.check_security_answers(answers):
            locked = u.register_recovery_failure()
            self.persist()
            if locked:
                return "Too many wrong attempts — recovery locked for 5 minutes."
            return f"Wrong answer(s). {User.MAX_RECOVERY_FAILS - u.failed_recovery} attempt(s) left."
        u.change_master_password(new_pwd)
        u.register_recovery_success()
        u.register_login_success()
        self.persist()
        return None

    def delete_account(self, u):
        if u in self.users:
            self.users.remove(u)
            self.persist()
            return True
        return False


# ============================================================
#  MENUS & BANNERS
# ============================================================
def print_welcome():
    print()
    print("  ██████╗  █████╗ ███████╗███████╗██╗    ██╗ ██████╗ ██████╗ ██████╗ ")
    print("  ██╔══██╗██╔══██╗██╔════╝██╔════╝██║    ██║██╔═══██╗██╔══██╗██╔══██╗")
    print("  ██████╔╝███████║███████╗███████╗██║ █╗ ██║██║   ██║██████╔╝██║  ██║")
    print("  ██╔═══╝ ██╔══██║╚════██║╚════██║██║███╗██║██║   ██║██╔══██╗██║  ██║")
    print("  ██║     ██║  ██║███████║███████║╚███╔███╔╝╚██████╔╝██║  ██║██████╔╝")
    print("  ╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝ ╚══╝╚══╝  ╚═════╝ ╚═╝  ╚═╝╚═════╝")
    print()
    print("  ███╗   ███╗ █████╗ ███╗  ██╗ █████╗  ██████╗ ███████╗██████╗ ")
    print("  ████╗ ████║██╔══██╗████╗ ██║██╔══██╗██╔════╝ ██╔════╝██╔══██╗")
    print("  ██╔████╔██║███████║██╔██╗██║███████║██║  ███╗█████╗  ██████╔╝")
    print("  ██║╚██╔╝██║██╔══██║██║╚████║██╔══██║██║   ██║██╔══╝  ██╔══██╗")
    print("  ██║ ╚═╝ ██║██║  ██║██║ ╚███║██║  ██║╚██████╔╝███████╗██║  ██║")
    print("  ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚══╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝")
    print()
    print("  ╔----------------------------=-----------------------------------╗")
    print("  ║                by Zeeshan Ali and Muhammad Hassan              ║")
    print("  ║          Encrypt • Decrypt • Generate • Analyse • Store        ║")
    print("  ╚----------------------------------------------------------------╝")
    print()


def bye():
    print("\n")
    print("████████╗██╗  ██╗ █████╗ ███╗   ██╗██╗  ██╗    ██╗   ██╗ ██████╗ ██╗   ██╗")
    print("╚══██╔══╝██║  ██║██╔══██╗████╗  ██║██║ ██╔╝    ╚██╗ ██╔╝██╔═══██╗██║   ██║")
    print("   ██║   ███████║███████║██╔██╗ ██║█████╔╝      ╚████╔╝ ██║   ██║██║   ██║")
    print("   ██║   ██╔══██║██╔══██║██║╚██╗██║██╔═██╗       ╚██╔╝  ██║   ██║██║   ██║")
    print("   ██║   ██║  ██║██║  ██║██║ ╚████║██║  ██╗       ██║   ╚██████╔╝╚██████╔╝")
    print("   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝       ╚═╝    ╚═════╝  ╚═════╝ ")
    print("  ╔----------------------------=-----------------------------------╗")
    print("  ║             For using the Personal Password Manager             ║")
    print("  ╚----------------------------------------------------------------╝")
    sys.exit(0)


def print_auth_menu():
    print("\n")
    print("  ╔-------------------------------")
    print("  ║   PERSONAL PASSWORD MANAGER   ")
    print("  ╠-------------------------------")
    print("  ║   1.  Sign Up         ")
    print("  ║   2.  Log In          ")
    print("  ║   3.  Forgot Master Password  ")
    print("  ║   4.  Exit            ")
    print("  ╚-------------------------------")


def print_landing_menu(user):
    print("\n")
    print("  ╔-----------------------------")
    print(f"  ║  👤  {shorten(user.name + '  |  ' + user.email, 37):<37}║")
    print("  ╠-----------------------------")
    print("  ║   1.  User Dashboard  (Vault)    ")
    print("  ║   2.  Tools          ")
    print("  ║   3.  Logout         ")
    print("  ║   4.  Exit           ")
    print("  ╚-----------------------------")


def print_dashboard_menu(user):
    count = len(user.vault)
    print()
    print("  ╔---------------------------------------")
    print(f"  ║   DASHBOARD  —  {count} {'entry' if count == 1 else 'entries':<23}║")
    print("  ╠--------------------------------------- ")
    print("  ║  ── Add ───────────────────────────────")
    print("  ║   1.  Add Password Entry               ")
    print("  ║   2.  Add Secure Note                  ")
    print("  ║  ── View ──────────────────────────────")
    print("  ║   3.  View Entry (masked)              ")
    print("  ║   4.  Reveal Entry (decrypt + auth)    ")
    print("  ║  ── Manage ────────────────────────────")
    print("  ║   5.  Edit Entry                       ")
    print("  ║   6.  Delete Entry                     ")
    print("  ║   7.  Search Vault                     ")
    print("  ║   8.  Backup Codes (per platform)      ")
    print("  ║  ── Account & Security ────────────────")
    print("  ║   9.  Change Master Password           ")
    print("  ║  10.  Recovery Questions               ")
    print("  ║  11.  Clear Entire Vault               ")
    print("  ║  12.  Delete My Account                ")
    print("  ║  13.  Back to Main Menu                ")
    print("  ╚--------------------------------------- ")


def print_tools_menu():
    print()
    print("  ╔---------------------------------------")
    print("  ║               TOOLS                   ")
    print("  ╠---------------------------------------")
    print("  ║   1.  Encrypt / Decrypt Text          ")
    print("  ║   2.  Check Password Strength         ")
    print("  ║   3.  Generate Strong Password        ")
    print("  ║   4.  Text Case Converter             ")
    print("  ║   5.  Vault Stats Report              ")
    print("  ║   6.  Leak / Common Password Check    ")
    print("  ║   7.  Back to Main Menu               ")
    print("  ╚---------------------------------------")


# ============================================================
#  DASHBOARD ACTIONS
# ============================================================
auth = None


def prompt_nonblank(label, error):
    while True:
        v = ask(label)
        if InputValidator.is_non_blank(v):
            return v
        print(error)


def prompt_entry_number(user, label):
    """Show the vault and ask for an entry number. Returns a 0-based index or None."""
    user.list_vault()
    if not user.vault:
        return None
    s = ask(label)
    if not InputValidator.is_int_in_range(s, 1, len(user.vault)):
        print(f"  Enter a number between 1 and {len(user.vault)}.")
        return None
    return int(s) - 1


def add_password(user):
    print("  ╔----------------------------")
    print("  ║    ADD PASSWORD ENTRY      ")
    print("  ╚----------------------------")
    title = prompt_nonblank("  Platform (e.g. Gmail) : ", "  Title cannot be empty.")
    uname = prompt_nonblank("  Username / Email : ", "  Username/Email cannot be empty.")
    pwd = prompt_nonblank("  Password            : ", "  Password cannot be empty.")
    print(PasswordStrengthChecker.check(pwd))
    PasswordLeakChecker.check(pwd)
    entry = PasswordEntry(title, uname, pwd)
    user.add_entry(entry)
    if ask("  Do you have backup codes for this platform? (y/n): ").lower() == "y":
        collect_backup_codes(entry)
    auth.persist()


def add_note(user):
    print("  ╔------------------------")
    print("  ║    ADD SECURE NOTE     ")
    print("  ╚------------------------")
    title = prompt_nonblank("  Note Title : ", "  Title cannot be empty.")
    content = prompt_nonblank("  Note Content : ", "  Note content cannot be empty.")
    user.add_entry(NoteEntry(title, content))
    auth.persist()


def view_entry_prompt(user):
    i = prompt_entry_number(user, "  Entry number: ")
    if i is not None:
        user.view_entry(i)


def reveal_entry_prompt(user):
    i = prompt_entry_number(user, "  Entry number to reveal: ")
    if i is None:
        return
    if user.check_password(ask_secret("  Confirm Master Password: ")):
        user.reveal_entry(i)
        ask("  Press Enter to hide the details and clear the screen... ")
        clear_screen()
    else:
        print("  Wrong master password!\n")


def edit_entry_prompt(user):
    i = prompt_entry_number(user, "  Entry number to edit: ")
    if i is None:
        return
    e = user.vault[i]
    print("\n  (Press Enter on any field to keep its current value)")
    if isinstance(e, PasswordEntry):
        v = ask(f"  Username / Email [{e.username}] : ")
        if v:
            e.username = v
        v = ask("  New Password (Enter = keep) : ")
        if v:
            print(PasswordStrengthChecker.check(v))
            PasswordLeakChecker.check(v)
            e.set_password(v)
    else:
        v = ask(f"  Note Title [{e.title}] : ")
        if v:
            e.title = v
        v = ask("  New Note Content (Enter = keep) : ")
        if v:
            e.note_content = v
    auth.persist()
    print("  Entry updated.\n")


def delete_entry_prompt(user):
    i = prompt_entry_number(user, "  Entry number to delete: ")
    if i is None:
        return
    if not user.delete_entry(i):
        print("  Could not delete entry.")
    auth.persist()


def search_prompt(user):
    kw = ask("  Search keyword: ")
    if not InputValidator.is_non_blank(kw):
        print("  Search keyword cannot be empty.")
        return
    user.search_vault(kw)


# ── backup codes ──────────────────────────────────────────
def collect_backup_codes(entry):
    print("\n  Enter the backup codes this platform gave you.")
    print("  One per line (or comma-separated). Press Enter on an empty line when done.")
    codes = []
    while True:
        line = ask("  > ")
        if not line:
            break
        codes.extend(p for p in line.split(",") if p.strip())
    added = entry.add_backup_codes(codes)
    skipped = len(codes) - added
    msg = f"  {added} backup code(s) saved (encrypted) for {entry.title}."
    if skipped:
        msg += f" ({skipped} duplicate/blank skipped)"
    print(msg)


def print_backup_codes(entry):
    codes = entry.get_backup_codes()
    print()
    print("  ╔------------------------------------------")
    print(f"  ║  BACKUP CODES — {shorten(entry.title, 24):<24}   ")
    print("  ╠------------------------------------------")
    if not codes:
        print("  ║  (no codes saved yet)                    ")
    for n, (code, used) in enumerate(codes, 1):
        mark = "[x] USED  " if used else "[ ] unused"
        print(f"  ║  [{n:>2}]  {mark}  {code}")
    print("  ╚------------------------------------------\n")


def backup_codes_prompt(user):
    print("  ╔------------------------------------------")
    print("  ║        BACKUP CODES  (per platform)       ")
    print("  ╚------------------------------------------")
    if not any(isinstance(e, PasswordEntry) for e in user.vault):
        print("  No password entries yet — add a platform first.\n")
        return
    print()
    for n, e in enumerate(user.vault, 1):
        if isinstance(e, PasswordEntry):
            print(f"  [{n:>2}]  {shorten(e.title, 22):<22} {e._backup_text()}")
    s = ask("\n  Platform entry number: ")
    if not InputValidator.is_int_in_range(s, 1, len(user.vault)):
        print(f"  Enter a number between 1 and {len(user.vault)}.")
        return
    entry = user.vault[int(s) - 1]
    if not isinstance(entry, PasswordEntry):
        print("  Backup codes can only be added to password entries (not notes).")
        return
    if not user.check_password(ask_secret("  Confirm Master Password: ")):
        print("  Wrong master password!\n")
        return
    while True:
        print()
        print("  ╔-------------------------------------")
        print(f"  ║  {shorten(entry.title, 20):<20} — {entry._backup_text():<22}")
        print("  ╠-------------------------------------")
        print("  ║   1.  Add backup codes              ")
        print("  ║   2.  View backup codes             ")
        print("  ║   3.  Mark a code as used           ")
        print("  ║   4.  Delete one code               ")
        print("  ║   5.  Delete ALL codes              ")
        print("  ║   6.  Back                          ")
        print("  ╚-------------------------------------")
        ch = ask("\n  Choose: ")
        if ch == "1":
            collect_backup_codes(entry)
            auth.persist()
        elif ch == "2":
            print_backup_codes(entry)
        elif ch in ("3", "4"):
            if not entry.backup_codes:
                print("  No codes saved yet.")
                continue
            print_backup_codes(entry)
            n = ask("  Code number: ")
            if not InputValidator.is_int_in_range(n, 1, len(entry.backup_codes)):
                print(f"  Enter a number between 1 and {len(entry.backup_codes)}.")
                continue
            idx = int(n) - 1
            if ch == "3":
                entry.mark_backup_used(idx)
                print("  Marked as used.")
            else:
                entry.delete_backup_code(idx)
                print("  Code deleted.")
            auth.persist()
        elif ch == "5":
            if not entry.backup_codes:
                print("  No codes saved yet.")
            elif ask("  Type  YES  to delete all codes: ") == "YES":
                entry.clear_backup_codes()
                auth.persist()
                print("  All backup codes deleted.")
            else:
                print("  Cancelled.")
        elif ch == "6":
            return
        else:
            print("  Invalid option. Choose 1–6.")


# ── account & security ────────────────────────────────────
def change_master_password_tool(user):
    print("\n")
    print("  ╔---------------------------")
    print("  ║  CHANGE MASTER PASSWORD   ")
    print("  ╚---------------------------")
    current = ask_secret("  Current Master Password : ")
    if not user.check_password(current):
        print("  Wrong current password. Aborted.\n")
        return
    while True:
        new_pwd = ask_secret("  New Master Password : ")
        if not InputValidator.is_valid_master_password(new_pwd):
            print("  Password too short — minimum 6 characters.")
            continue
        if new_pwd == current:
            print("  New password must be different from current.")
            continue
        if new_pwd != ask_secret("  Confirm New Password     : "):
            print(" Passwords don't match. Try again.")
            continue
        break
    print(PasswordStrengthChecker.check(new_pwd))
    user.change_master_password(new_pwd)
    auth.persist()
    print("  Master password updated successfully!\n")


def security_questions_prompt(user):
    print("  ╔-----------------------------------------")
    print("  ║        RECOVERY QUESTIONS                ")
    print("  ╚-----------------------------------------")
    if user.has_security():
        print("  Your current questions:")
        for i, item in enumerate(user.security, 1):
            print(f"   {i}. {item['q']}")
    else:
        print("  You have no recovery questions yet — without them a forgotten")
        print("  master password cannot be recovered.")
    if not user.check_password(ask_secret("\n  Confirm Master Password: ")):
        print("  Wrong master password!\n")
        return
    if user.has_security() and ask("  Type  YES  to replace them with new ones: ") != "YES":
        print("  Cancelled.")
        return
    user.security = SecurityQuestions.setup()
    auth.persist()


def clear_vault_prompt(user):
    if not user.vault:
        print("  Vault is already empty.")
        return
    print("  ╔----------------------------------------")
    print("  ║           CLEAR ENTIRE VAULT           ")
    print(f"  ║  This will DELETE all {len(user.vault):<4} entries!    ")
    print("  ╚----------------------------------------")
    if not user.check_password(ask_secret("  Confirm Master Password : ")):
        print("  Wrong password. Aborted.")
        return
    if ask("  Type  YES  to confirm : ") != "YES":
        print("  Cancelled.")
        return
    user.clear_vault()
    auth.persist()
    print("  Vault cleared successfully.\n")


def delete_account_prompt(user):
    """Returns True only if the account was really deleted."""
    print("  ╔--------------------------------------------")
    print("  ║              DELETE ACCOUNT                ")
    print("  ║   Your account + all vault data will be    ")
    print("  ║   permanently erased. Cannot be undone!    ")
    print("  ╚--------------------------------------------")
    if not user.check_password(ask_secret("  Confirm Master Password : ")):
        print("  Wrong password. Aborted.")
        return False
    if ask("  Type  DELETE  to confirm: ") != "DELETE":
        print("  Cancelled.")
        return False
    auth.delete_account(user)
    print("  Account deleted. Redirecting to login...\n")
    return True


# ============================================================
#  TOOLS
# ============================================================
def encrypt_decrypt_tool():
    print("\n")
    print("  ╔--------------------------------------------")
    print("  ║             Caesar Cipher Tool             ")
    print("  ╠--------------------------------------------")
    print("  ║    Algorithm : Caesar Cipher  +  Base64    ")
    print("  ║    Key Range : 1  to  26  (you choose!)    ")
    print("  ╠--------------------------------------------")
    print("  ║  1. Encrypt text                           ")
    print("  ║  2. Decrypt text                           ")
    print("  ╚--------------------------------------------")
    ch = ask("\n  Choose (1/2): ")
    if ch not in ("1", "2"):
        print("  ❌ Invalid choice. Enter 1 or 2.\n")
        return
    key = 0
    while key < 1 or key > 26:
        k = ask("  Enter your Secret Key (1-26): ")
        if not InputValidator.is_int_in_range(k, 1, 26):
            print("  ❌ Key must be a number between 1 and 26.")
            continue
        key = int(k)
    text = ask("  Enter text: ")
    if not InputValidator.is_non_blank(text):
        print("  ❌ Text cannot be empty.\n")
        return
    if ch == "1":
        after_caesar = apply_caesar_only(text, key, False)
        final_enc = base64.b64encode(after_caesar.encode("utf-8")).decode("ascii")
        print("  ╔--------------------------------------------")
        print("  ║             ENCRYPTION STEPS               ")
        print("  ╠--------------------------------------------")
        print(f"  ║  Key Used     : {key:<27} ")
        print(f"  ║  Original     : {shorten(text, 27):<27} ")
        print(f"  ║  Step 1 Caesar: {shorten(after_caesar, 27):<27} ")
        print(f"  ║  Step 2 Base64: {shorten(final_enc, 27):<27} ")
        print("  ╠---------------------------------------------\n")
        print("  ║  FINAL ENCRYPTED OUTPUT:" + final_enc)
        print("  ╚--------------------------------------------")
        print(f"\n  Save your key ({key}) to decrypt later!\n")
    else:
        try:
            decoded = base64.b64decode(text, validate=True).decode("utf-8")
            decrypted = apply_caesar_only(decoded, key, True)
            print("  ╔--------------------------------------------")
            print("  ║              DECRYPTION STEPS              ")
            print("  ╠--------------------------------------------\n")
            print(f"  ║  Key Used      : {key:<26} ")
            print(f"  ║  Encrypted     : {shorten(text, 26):<26} ")
            print(f"  ║  Step 1 Base64 : {shorten(decoded, 26):<26} ")
            print(f"  ║  Step 2 Caesar : {shorten(decrypted, 26):<26} ")
            print("  ╠--------------------------------------------\n")
            print("  ║  FINAL DECRYPTED OUTPUT: " + decrypted)
            print("  ╚---------------------------------------------")
        except Exception:
            print("  Decryption failed! Wrong key or invalid Base64 text.\n")


def check_strength_tool():
    print("  ╔-----------------------------")
    print("  ║   CHECK PASSWORD STRENGTH   ")
    print("  ╚---------------------------- ")
    pwd = prompt_nonblank("  Enter password to check: ", "  Password cannot be empty.")
    print(PasswordStrengthChecker.check(pwd))
    PasswordLeakChecker.check(pwd)


def generate_password_tool():
    print("  ╔-------------------------")
    print("  ║   PASSWORD  GENERATOR   ")
    print("  ╚-------------------------")
    len_str = ask("  Length (8-64, default 16): ")
    length = 16
    if InputValidator.is_int_in_range(len_str, 8, 64):
        length = int(len_str)
    elif len_str:
        print("  Invalid length, using default (16).")
    upper = ask("  Include UPPERCASE? (y/n): ").lower() == "y"
    lower = ask("  Include lowercase? (y/n): ").lower() == "y"
    digits = ask("  Include digits?    (y/n): ").lower() == "y"
    symbols = ask("  Include symbols?   (y/n): ").lower() == "y"
    print("\n")
    print("  ╔--------------------------------------")
    print("  ║   Generated Passwords  (pick one):   ")
    print("  ╠--------------------------------------")
    for i in range(1, 4):
        p = PasswordGenerator.generate(length, upper, lower, digits, symbols)
        print(f"  ║  [{i}]  {p:<38} ")
    print("  ╚--------------------------------------")
    chosen = ask("\n  Paste a password here to check its strength (or Enter to skip): ")
    if chosen:
        print(PasswordStrengthChecker.check(chosen))
        PasswordLeakChecker.check(chosen)
    print()


def case_converter_tool():
    print("\n")
    print("  ╔-------------------------")
    print("  ║    TEXT CASE CONVERTER    ")
    print("  ╠-------------------------\n")
    print("  ║  1. UPPERCASE             ")
    print("  ║  2. lowercase             ")
    print("  ║  3. Title Case            ")
    print("  ║  4. camelCase             ")
    print("  ║  5. snake_case            ")
    print("  ║  6. kebab-case            ")
    print("  ║  7. Reverse Text          ")
    print("  ╚---------------------------")
    while True:
        m = ask("  Choose mode (1-7): ")
        if InputValidator.is_int_in_range(m, 1, 7):
            mode = int(m)
            break
        print("  Enter a number between 1 and 7.")
    text = ask("  Enter text: ")
    if not InputValidator.is_non_blank(text):
        print("  ❌ Text cannot be empty.")
        return
    result = TextCaseConverter.convert(text, mode)
    print("\n")
    print("  ╔---------------------------------------------")
    print(f"  ║  Input  : {shorten(text, 33):<33} ")
    print(f"  ║  Output : {shorten(result, 33):<33} ")
    print("  ╚---------------------------------------------")
    print("  Full output: " + result + "\n")


def vault_stats_tool(user):
    if not user.vault:
        print("  Vault is empty — nothing to report.")
        return
    VaultStatsReport.print_report(user.vault)


def leak_checker_tool():
    print("\n")
    print("  ╔----------------------------------")
    print("  ║   LEAK / COMMON PASSWORD CHECK   ")
    print("  ╚----------------------------------")
    pwd = prompt_nonblank("  Enter password to check: ", "  Password cannot be empty.")
    print(PasswordStrengthChecker.check(pwd))
    PasswordLeakChecker.check(pwd)


# ============================================================
#  MAIN FLOW
# ============================================================
def auth_flow():
    """Sign up / log in / recover. Returns a logged-in User (or exits)."""
    while True:
        print_auth_menu()
        c = ask("\n  Choose: ")
        user = None
        if c == "1":
            user = auth.signup()
        elif c == "2":
            user = auth.login()
        elif c == "3":
            auth.recover_password()
        elif c == "4":
            bye()
        else:
            print("  Invalid choice. Enter 1, 2, 3 or 4.\n")
        if user is not None:
            if not user.has_security():
                print("  ⚠️  You have no recovery questions set. Add them from")
                print("     Dashboard → Recovery Questions, so a forgotten master")
                print("     password can be recovered.\n")
            return user


def dashboard(user):
    """Returns 'deleted' if the account was deleted, else 'back'."""
    while True:
        print_dashboard_menu(user)
        opt = ask("\n  Choose: ")
        if opt == "1":
            add_password(user)
        elif opt == "2":
            add_note(user)
        elif opt == "3":
            view_entry_prompt(user)
        elif opt == "4":
            reveal_entry_prompt(user)
        elif opt == "5":
            edit_entry_prompt(user)
        elif opt == "6":
            delete_entry_prompt(user)
        elif opt == "7":
            search_prompt(user)
        elif opt == "8":
            backup_codes_prompt(user)
        elif opt == "9":
            change_master_password_tool(user)
        elif opt == "10":
            security_questions_prompt(user)
        elif opt == "11":
            clear_vault_prompt(user)
        elif opt == "12":
            if delete_account_prompt(user):
                return "deleted"
        elif opt == "13":
            return "back"
        else:
            print("  Invalid option. Choose 1–13.\n")


def tools_menu(user):
    while True:
        print_tools_menu()
        opt = ask("\n  Choose: ")
        if opt == "1":
            encrypt_decrypt_tool()
        elif opt == "2":
            check_strength_tool()
        elif opt == "3":
            generate_password_tool()
        elif opt == "4":
            case_converter_tool()
        elif opt == "5":
            vault_stats_tool(user)
        elif opt == "6":
            leak_checker_tool()
        elif opt == "7":
            return
        else:
            print("  Invalid option. Choose 1–7.\n")


def main():
    global auth
    print_welcome()
    auth = AuthManager()
    current = auth_flow()
    while True:
        print_landing_menu(current)
        choice = ask("\n  Choose: ")
        if choice == "1":
            if dashboard(current) == "deleted":
                current = auth_flow()
        elif choice == "2":
            tools_menu(current)
        elif choice == "3":
            print("  Logged out.\n")
            current = auth_flow()
        elif choice == "4":
            print("\n  Stay safe! Goodbye. \n")
            break
        else:
            print("  Invalid choice. Enter 1, 2, 3 or 4.\n")


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        print("\n\n  Stay safe! Goodbye. \n")
        sys.exit(0)

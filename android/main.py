# -*- coding: utf-8 -*-
"""
Personal Password Manager — Android GUI (Kivy)
Tool created by: Zeeshan Ali

Needs password_manager.py in the same folder (already copied here).
Test on PC:   pip install kivy  &&  python main.py
Build APK:    see buildozer.spec  (run `buildozer android debug` on Linux/WSL)
"""
import base64
import os
import re

from kivy.app import App
from kivy.clock import Clock
from kivy.core.clipboard import Clipboard
from kivy.core.window import Window
from kivy.metrics import dp
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.button import Button
from kivy.uix.gridlayout import GridLayout
from kivy.uix.label import Label
from kivy.uix.popup import Popup
from kivy.uix.scrollview import ScrollView
from kivy.uix.spinner import Spinner
from kivy.uix.textinput import TextInput

import password_manager as pm

Window.softinput_mode = "below_target"
BANK = pm.SecurityQuestions.QUESTION_BANK
LEVELS = ["Very weak", "Very weak", "Weak", "Fair", "Good", "Strong", "Excellent"]
RED = (1, .45, .45, 1)


# ───────────────────────── small UI helpers ─────────────────────────
def btn(text, cb, h=48, **kw):
    b = Button(text=text, size_hint_y=None, height=dp(h), **kw)
    b.bind(on_release=lambda *_: cb())
    return b


def lbl(text, **kw):
    l = Label(text=text, size_hint_y=None, halign="left", valign="middle", **kw)
    l.bind(width=lambda i, w: setattr(i, "text_size", (w, None)),
           texture_size=lambda i, s: setattr(i, "height", s[1] + dp(8)))
    return l


def form(title, fields, on_ok, ok="OK", info=None):
    """fields = [(key, label, secret, default[, choices])]. on_ok(values) -> error str or None."""
    box = BoxLayout(orientation="vertical", spacing=dp(6), padding=dp(8))
    grid = GridLayout(cols=1, spacing=dp(6), size_hint_y=None)
    grid.bind(minimum_height=grid.setter("height"))
    if info:
        grid.add_widget(lbl(info))
    ws = {}
    for f in fields:
        key, label, secret, default = f[:4]
        choices = f[4] if len(f) > 4 else None
        grid.add_widget(lbl(label))
        if choices:
            w = Spinner(text=default or choices[0], values=choices, size_hint_y=None, height=dp(52))
        else:
            w = TextInput(text=default, password=secret, multiline=False, size_hint_y=None, height=dp(46))
        grid.add_widget(w)
        ws[key] = w
    sv = ScrollView()
    sv.add_widget(grid)
    box.add_widget(sv)
    err = lbl("", color=RED)
    box.add_widget(err)
    p = Popup(title=title, content=box, size_hint=(.95, .92))

    def go():
        msg = on_ok({k: w.text.strip() for k, w in ws.items()})
        if msg:
            err.text = msg
        else:
            p.dismiss()
    row = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(8))
    row.add_widget(btn("Cancel", p.dismiss))
    row.add_widget(btn(ok, go))
    box.add_widget(row)
    p.open()
    return p


def show_text(title, text, copy=None, auto_close=None):
    box = BoxLayout(orientation="vertical", spacing=dp(6), padding=dp(8))
    sv = ScrollView()
    sv.add_widget(lbl(text))
    box.add_widget(sv)
    p = Popup(title=title, content=box, size_hint=(.95, .85))
    if copy is not None:
        box.add_widget(btn("Copy", lambda: Clipboard.copy(copy)))
    box.add_widget(btn("Close", p.dismiss))
    p.open()
    if auto_close:
        Clock.schedule_once(lambda dt: p.dismiss(), auto_close)
    return p


def confirm(text, yes):
    box = BoxLayout(orientation="vertical", spacing=dp(8), padding=dp(10))
    box.add_widget(lbl(text))
    p = Popup(title="Confirm", content=box, size_hint=(.9, .4))
    row = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(8))
    row.add_widget(btn("No", p.dismiss))
    row.add_widget(btn("Yes", lambda: (p.dismiss(), yes())))
    box.add_widget(row)
    p.open()


def later(fn, t=0.25):
    Clock.schedule_once(lambda dt: fn(), t)


def menu(title, items):
    """items = [(label, callback)] shown as a list of big buttons."""
    box = BoxLayout(orientation="vertical", spacing=dp(6), padding=dp(8))
    p = Popup(title=title, content=box, size_hint=(.9, None), height=dp(64 + 54 * (len(items) + 1)))
    for t, c in items:
        box.add_widget(btn(t, lambda c=c: (p.dismiss(), later(c))))
    box.add_widget(btn("Close", p.dismiss))
    p.open()


def sec_fields():
    f = []
    for i in (1, 2, 3):
        f += [(f"q{i}", f"Question {i}", False, BANK[i - 1], BANK),
              (f"a{i}", "Answer", True, ""), (f"c{i}", "Confirm answer", True, "")]
    return f


def sec_from(v):
    return pm.SecurityQuestions.build([(v[f"q{i}"], v[f"a{i}"], v[f"c{i}"]) for i in (1, 2, 3)])


def strength_text(p):
    s = pm.PasswordStrengthChecker.score(p)
    checks = ((len(p) >= 8, "Use at least 8 characters"), (len(p) >= 12, "12+ characters is even better"),
              (re.search("[A-Z]", p), "Add uppercase letters"), (re.search("[a-z]", p), "Add lowercase letters"),
              (re.search(r"\d", p), "Add numbers"), (pm.PasswordStrengthChecker._SPECIAL.search(p), "Add symbols"))
    tips = [f"- {t}" for ok, t in checks if not ok]
    bad = (p.lower() in pm.PasswordLeakChecker.COMMON_PASSWORDS or len(set(p)) == 1
           or pm.PasswordLeakChecker._is_sequential(p))
    return (f"Strength: {LEVELS[s]}  ({s}/6)\n\n"
            + ("WARNING: common / repeated / sequential password — likely already leaked!\n\n" if bad
               else "Not in the common-password list.\n\n")
            + ("\n".join(tips) if tips else "No improvements needed."))


def stats_text(vault):
    pw = [e for e in vault if isinstance(e, pm.PasswordEntry)]
    if not vault:
        return "Vault is empty."
    weak = [e.title for e in pw if pm.PasswordStrengthChecker.score(e.get_decrypted_password()) <= 2]
    seen = {}
    for e in pw:
        seen.setdefault(e.get_decrypted_password(), []).append(e.title)
    reused = [" = ".join(t) for t in seen.values() if len(t) > 1]
    nocodes = [e.title for e in pw if not e.backup_codes]
    low = [e.title for e in pw if e.backup_codes and e.unused_backup_count() <= 2]
    lines = [f"Total entries: {len(vault)}", f"Passwords: {len(pw)}   Notes: {len(vault) - len(pw)}", ""]
    for head, items in (("Weak passwords", weak), ("Reused passwords", reused),
                        ("No backup codes saved", nocodes), ("Backup codes running low", low)):
        lines.append(f"{head}: " + (", ".join(items) if items else "none"))
    return "\n".join(lines)


# ───────────────────────── the app ─────────────────────────
class PMApp(App):
    title = "Password Manager"

    def build(self):
        d = self.user_data_dir
        pm.StorageManager.DATA_DIR = d
        pm.StorageManager.VAULT_FILE = os.path.join(d, "vault.dat")
        self.auth = pm.AuthManager()
        self.user = None
        self.query = ""
        self.root_box = BoxLayout(orientation="vertical")
        self.login_screen()
        return self.root_box

    def show(self, w):
        self.root_box.clear_widgets()
        self.root_box.add_widget(w)

    # ── auth ──────────────────────────────────────────────
    def login_screen(self):
        self.user = None
        box = BoxLayout(orientation="vertical", spacing=dp(12), padding=dp(28))
        box.add_widget(Label(text="[b]Personal\nPassword Manager[/b]", markup=True, font_size="26sp",
                             halign="center"))
        for t, c in (("Log In", self.login_form), ("Sign Up", self.signup_form),
                     ("Forgot Master Password", self.forgot_form)):
            box.add_widget(btn(t, c, 56))
        box.add_widget(Label(size_hint_y=.4))
        self.show(box)

    def login_form(self):
        def ok(v):
            u, err = self.auth.try_login(v["email"], v["pwd"])
            if err:
                return err
            self.user = u
            self.dashboard()
        form("Log In", [("email", "Email", False, ""), ("pwd", "Master password", True, "")], ok, "Log In")

    def signup_form(self):
        def ok(v):
            sec, err = sec_from(v)
            if err:
                return err
            u, err = self.auth.try_signup(v["name"], v["email"], v["p1"], v["p2"], sec)
            if err:
                return err
            self.user = u
            self.dashboard()
        form("Create Account", [("name", "Full name", False, ""), ("email", "Email", False, ""),
                                ("p1", "Master password (min 6)", True, ""),
                                ("p2", "Confirm password", True, "")] + sec_fields(), ok, "Create",
             info="Pick 3 recovery questions. To reset a forgotten master password you must answer ALL of them.")

    def forgot_form(self):
        def ok(v):
            email = v["email"]
            qs, err = self.auth.recovery_questions(email)
            if err:
                return err

            def ok2(w):
                err2 = self.auth.try_recover(email, [w[f"a{i}"] for i in range(len(qs))], w["n1"], w["n2"])
                if err2:
                    return err2
                later(lambda: show_text("Done", "Master password reset. Your vault is untouched.\nPlease log in."))
            later(lambda: form("Security questions", [(f"a{i}", q, True, "") for i, q in enumerate(qs)]
                               + [("n1", "New master password", True, ""),
                                  ("n2", "Confirm new password", True, "")], ok2, "Reset",
                               info="Answers are not case-sensitive."))
        form("Forgot Master Password", [("email", "Account email", False, "")], ok, "Next")

    # ── dashboard ─────────────────────────────────────────
    def dashboard(self):
        u = self.user
        box = BoxLayout(orientation="vertical", spacing=dp(6), padding=dp(8))
        box.add_widget(lbl(f"[b]{u.name}[/b]  ({u.email})", markup=True))
        top = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(6))
        top.add_widget(btn("+ Password", self.add_password))
        top.add_widget(btn("+ Note", self.add_note))
        top.add_widget(btn("Menu", self.main_menu))
        box.add_widget(top)
        s = TextInput(hint_text="Search…", text=self.query, multiline=False, size_hint_y=None, height=dp(44))
        s.bind(text=lambda i, t: (setattr(self, "query", t.strip().lower()), self.render_list()))
        box.add_widget(s)
        sv = ScrollView()
        self.list = GridLayout(cols=1, spacing=dp(6), size_hint_y=None)
        self.list.bind(minimum_height=self.list.setter("height"))
        sv.add_widget(self.list)
        box.add_widget(sv)
        self.show(box)
        self.render_list()
        if not u.has_security():
            later(lambda: show_text("No recovery questions",
                                    "You have no recovery questions yet.\nAdd them from Menu → Recovery Questions "
                                    "so a forgotten master password can be recovered."), .5)

    def render_list(self):
        self.list.clear_widgets()
        any_ = False
        for e in self.user.vault:
            if self.query and self.query not in e.title.lower() and self.query not in e.username.lower():
                continue
            any_ = True
            sub = (f"{e.username}   •   backup: {e._backup_text()}" if isinstance(e, pm.PasswordEntry)
                   else "Secure note")
            b = Button(text=f"[b]{e.title}[/b]\n{sub}", markup=True, size_hint_y=None, height=dp(64),
                       halign="left", valign="middle")
            b.bind(size=lambda i, s: setattr(i, "text_size", (s[0] - dp(20), None)))
            b.bind(on_release=lambda _b, e=e: self.entry_menu(e))
            self.list.add_widget(b)
        if not any_:
            self.list.add_widget(lbl("No entries yet. Tap  + Password  or  + Note."))

    def save(self):
        self.auth.persist()
        self.render_list()

    def ask_master(self, then, title="Confirm master password"):
        def ok(v):
            if not self.user.check_password(v["p"]):
                return "Wrong master password."
            later(then)
        form(title, [("p", "Master password", True, "")], ok)

    # ── entries ───────────────────────────────────────────
    def add_password(self):
        def ok(v):
            if not (v["t"] and v["u"] and v["p"]):
                return "Platform, username and password are required."
            e = pm.PasswordEntry(v["t"], v["u"], v["p"])
            e.add_backup_codes(v["b"].split(","))
            self.user.vault.append(e)
            self.save()
            if pm.PasswordStrengthChecker.score(v["p"]) <= 2 or v["p"].lower() in pm.PasswordLeakChecker.COMMON_PASSWORDS:
                later(lambda: show_text("Weak password", "Saved — but this password is weak or very common."))
        form("Add Password", [("t", "Platform (e.g. Gmail)", False, ""), ("u", "Username / Email", False, ""),
                              ("p", "Password", True, ""),
                              ("b", "Backup codes (optional, comma-separated)", False, "")], ok, "Save")

    def add_note(self):
        def ok(v):
            if not (v["t"] and v["c"]):
                return "Title and content are required."
            self.user.vault.append(pm.NoteEntry(v["t"], v["c"]))
            self.save()
        form("Add Secure Note", [("t", "Title", False, ""), ("c", "Content", False, "")], ok, "Save")

    def entry_menu(self, e):
        items = [("Reveal / Copy", lambda: self.reveal(e)), ("Edit", lambda: self.edit(e))]
        if isinstance(e, pm.PasswordEntry):
            items.append(("Backup codes", lambda: self.ask_master(lambda: self.backup_popup(e))))
        items.append(("Delete", lambda: confirm(f"Delete '{e.title}'?", lambda: (self.user.vault.remove(e),
                                                                                    self.save()))))
        menu(e.title, items)

    def reveal(self, e):
        def show():
            if isinstance(e, pm.PasswordEntry):
                pw = e.get_decrypted_password()
                show_text("Decrypted", f"Title: {e.title}\nUsername: {e.username}\nPassword: {pw}\n"
                                       f"Backup codes: {e._backup_text()}\n\n(closes in 30 seconds)",
                          copy=pw, auto_close=30)
            else:
                show_text("Decrypted note", f"{e.title}\n\n{e.note_content}", copy=e.note_content, auto_close=30)
        self.ask_master(show)

    def edit(self, e):
        def ok(v):
            if isinstance(e, pm.PasswordEntry):
                if v["a"]:
                    e.username = v["a"]
                if v["b"]:
                    e.set_password(v["b"])
            else:
                if v["a"]:
                    e.title = v["a"]
                if v["b"]:
                    e.note_content = v["b"]
            self.save()
        if isinstance(e, pm.PasswordEntry):
            fields = [("a", "Username / Email", False, e.username), ("b", "New password (blank = keep)", True, "")]
        else:
            fields = [("a", "Title", False, e.title), ("b", "New content (blank = keep)", False, "")]
        form("Edit entry", fields, ok, "Update")

    # ── backup codes ──────────────────────────────────────
    def backup_popup(self, e):
        box = BoxLayout(orientation="vertical", spacing=dp(6), padding=dp(8))
        sv = ScrollView()
        grid = GridLayout(cols=1, spacing=dp(6), size_hint_y=None)
        grid.bind(minimum_height=grid.setter("height"))
        sv.add_widget(grid)
        box.add_widget(sv)
        p = Popup(title=f"Backup codes — {e.title}", content=box, size_hint=(.95, .9))

        def render():
            grid.clear_widgets()
            codes = e.get_backup_codes()
            if not codes:
                grid.add_widget(lbl("No codes saved yet."))
            for i, (code, used) in enumerate(codes):
                b = btn(f"{'[USED]  ' if used else ''}{code}", lambda i=i, c=code, u=used: act(i, c, u), 52)
                if used:
                    b.background_color = (.5, .5, .5, 1)
                grid.add_widget(b)
            self.auth.persist()
            self.render_list()

        def act(i, code, used):
            menu(code, [("Copy", lambda: Clipboard.copy(code)),
                        ("Mark as used", lambda: (e.mark_backup_used(i), render())),
                        ("Delete this code", lambda: (e.delete_backup_code(i), render()))])

        def add():
            def ok(v):
                n = e.add_backup_codes(v["c"].split(","))
                render()
                return None if n else "No new codes found (blank or duplicates)."
            form("Add backup codes", [("c", "Codes (comma-separated)", False, "")], ok, "Add")

        def clear_all():
            if e.backup_codes:
                confirm("Delete ALL backup codes?", lambda: (e.clear_backup_codes(), render()))
        row = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(6))
        row.add_widget(btn("Add", add))
        row.add_widget(btn("Delete all", clear_all))
        row.add_widget(btn("Close", p.dismiss))
        box.add_widget(row)
        render()
        p.open()

    # ── menu / account ────────────────────────────────────
    def main_menu(self):
        menu("Menu", [("Tools", self.tools_menu), ("Change Master Password", self.change_pw),
                      ("Recovery Questions", self.set_security), ("Clear Entire Vault", self.clear_vault),
                      ("Delete My Account", self.delete_account), ("Logout", self.login_screen)])

    def change_pw(self):
        def ok(v):
            if not self.user.check_password(v["c"]):
                return "Current password is wrong."
            if not pm.InputValidator.is_valid_master_password(v["n"]):
                return "New password must be at least 6 characters."
            if v["n"] == v["c"]:
                return "New password must be different."
            if v["n"] != v["n2"]:
                return "Passwords don't match."
            self.user.change_master_password(v["n"])
            self.auth.persist()
            later(lambda: show_text("Done", "Master password updated."))
        form("Change Master Password", [("c", "Current password", True, ""), ("n", "New password", True, ""),
                                        ("n2", "Confirm new password", True, "")], ok, "Change")

    def set_security(self):
        def ok(v):
            if not self.user.check_password(v["mp"]):
                return "Wrong master password."
            sec, err = sec_from(v)
            if err:
                return err
            self.user.security = sec
            self.auth.persist()
            later(lambda: show_text("Saved", "Recovery questions saved."))
        form("Recovery Questions", [("mp", "Master password", True, "")] + sec_fields(), ok, "Save",
             info="Saving replaces any questions you set before.")

    def clear_vault(self):
        self.ask_master(lambda: confirm("Delete ALL entries? This cannot be undone.",
                                        lambda: (self.user.clear_vault(), self.save())))

    def delete_account(self):
        self.ask_master(lambda: confirm("Permanently delete your account and all its data?",
                                        lambda: (self.auth.delete_account(self.user), self.login_screen())))

    # ── tools ─────────────────────────────────────────────
    def tools_menu(self):
        menu("Tools", [("Check password strength", self.t_check), ("Generate passwords", self.t_gen),
                       ("Encrypt / Decrypt text", self.t_caesar), ("Text case converter", self.t_case),
                       ("Vault stats", lambda: show_text("Vault stats", stats_text(self.user.vault)))])

    def t_check(self):
        def ok(v):
            if not v["p"]:
                return "Enter a password."
            later(lambda: show_text("Strength", strength_text(v["p"])))
        form("Check password", [("p", "Password", False, "")], ok, "Check")

    def t_gen(self):
        sets = {"Letters + digits + symbols": (1, 1, 1, 1), "Letters + digits": (1, 1, 1, 0),
                "Letters only": (1, 1, 0, 0), "Digits only": (0, 0, 1, 0)}

        def ok(v):
            try:
                n = max(8, min(64, int(v["n"] or 16)))
            except ValueError:
                return "Length must be a number (8-64)."
            ps = [pm.PasswordGenerator.generate(n, *map(bool, sets[v["s"]])) for _ in range(3)]
            later(lambda: show_text("Generated (first one is copied)", "\n\n".join(ps), copy=ps[0]))
            Clipboard.copy(ps[0])
        form("Generate passwords", [("n", "Length (8-64)", False, "16"),
                                    ("s", "Characters", False, "Letters + digits + symbols", list(sets))], ok, "Generate")

    def t_caesar(self):
        def ok(v):
            try:
                k = int(v["k"])
                assert 1 <= k <= 26
            except (ValueError, AssertionError):
                return "Key must be a number between 1 and 26."
            if not v["t"]:
                return "Enter some text."
            if v["m"] == "Encrypt":
                res = base64.b64encode(pm.apply_caesar_only(v["t"], k, False).encode()).decode()
            else:
                try:
                    res = pm.apply_caesar_only(base64.b64decode(v["t"], validate=True).decode(), k, True)
                except Exception:
                    return "Decryption failed! Wrong key or invalid Base64 text."
            later(lambda: show_text(v["m"] + "ed text" if v["m"] == "Encrypt" else "Decrypted text", res, copy=res))
        form("Caesar + Base64", [("m", "Mode", False, "Encrypt", ["Encrypt", "Decrypt"]),
                                 ("k", "Key (1-26)", False, "7"), ("t", "Text", False, "")], ok, "Run")

    def t_case(self):
        modes = ["UPPERCASE", "lowercase", "Title Case", "camelCase", "snake_case", "kebab-case", "Reverse"]

        def ok(v):
            if not v["t"]:
                return "Enter some text."
            res = pm.TextCaseConverter.convert(v["t"], modes.index(v["m"]) + 1)
            later(lambda: show_text("Result", res, copy=res))
        form("Case converter", [("m", "Mode", False, modes[0], modes), ("t", "Text", False, "")], ok, "Convert")


if __name__ == "__main__":
    PMApp().run()

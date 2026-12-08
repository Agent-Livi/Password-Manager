#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Personal Password Manager — Windows GUI (Tkinter)
Tool created by: Zeeshan Ali

Keep this file in the same folder as password_manager.py, then run:
    python password_manager_gui_windows.py
Build an .exe:
    pip install pyinstaller
    pyinstaller --onefile --noconsole password_manager_gui_windows.py
"""
import base64
import contextlib
import io
import os
import sys
import tkinter as tk
from tkinter import messagebox, ttk

import password_manager as pm

# keep the vault next to the script / exe (same vault_data folder the CLI uses)
BASE = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) \
    else os.path.dirname(os.path.abspath(__file__))
pm.StorageManager.DATA_DIR = os.path.join(BASE, "vault_data")
pm.StorageManager.VAULT_FILE = os.path.join(pm.StorageManager.DATA_DIR, "vault.dat")

MONO = ("Consolas", 10)
BANK = pm.SecurityQuestions.QUESTION_BANK


def captured(fn, *args):
    """Run a function from password_manager that print()s and return its output."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        fn(*args)
    return buf.getvalue()


def form(parent, title, fields, on_ok, ok="OK", info=None):
    """Generic dialog. fields = [(key, label, secret, default[, choices])].
    on_ok(values) returns an error string (dialog stays open) or None (closes)."""
    w = tk.Toplevel(parent)
    w.title(title)
    w.transient(parent)
    w.resizable(False, False)
    row = 0
    if info:
        ttk.Label(w, text=info, wraplength=420, justify="left").grid(
            row=row, column=0, columnspan=2, padx=12, pady=(10, 4), sticky="w")
        row += 1
    ents = {}
    for f in fields:
        key, label, secret, default = f[:4]
        choices = f[4] if len(f) > 4 else None
        ttk.Label(w, text=label, wraplength=230, justify="right").grid(
            row=row, column=0, sticky="e", padx=(12, 6), pady=4)
        if choices:
            e = ttk.Combobox(w, values=choices, width=52)
        else:
            e = ttk.Entry(w, width=36, show="•" if secret else "")
        e.insert(0, default)
        e.grid(row=row, column=1, padx=(0, 12), pady=4, sticky="w")
        ents[key] = e
        row += 1
    err = ttk.Label(w, foreground="#c0392b", wraplength=420)
    err.grid(row=row, column=0, columnspan=2, padx=12)

    def go(_=None):
        msg = on_ok({k: e.get().strip() for k, e in ents.items()})
        if msg:
            err.config(text=msg)
        else:
            w.destroy()

    bar = ttk.Frame(w)
    bar.grid(row=row + 1, column=0, columnspan=2, pady=10)
    ttk.Button(bar, text=ok, command=go).pack(side="left", padx=6)
    ttk.Button(bar, text="Cancel", command=w.destroy).pack(side="left", padx=6)
    w.bind("<Return>", go)
    w.bind("<Escape>", lambda _e: w.destroy())
    if ents:
        next(iter(ents.values())).focus_set()
    try:
        w.wait_visibility()
        w.grab_set()
    except tk.TclError:
        pass
    return w


def show_text(parent, title, text, copy=None, auto_close=None, width=64, height=16):
    w = tk.Toplevel(parent)
    w.title(title)
    w.transient(parent)
    t = tk.Text(w, width=width, height=height, font=MONO, wrap="word")
    t.insert("1.0", text)
    t.config(state="disabled")
    t.pack(padx=10, pady=10, fill="both", expand=True)
    bar = ttk.Frame(w)
    bar.pack(pady=(0, 10))
    if copy is not None:
        def do_copy():
            parent.clipboard_clear()
            parent.clipboard_append(copy)
        ttk.Button(bar, text="Copy", command=do_copy).pack(side="left", padx=6)
    ttk.Button(bar, text="Close", command=w.destroy).pack(side="left", padx=6)
    if auto_close:
        w.after(auto_close * 1000, lambda: w.winfo_exists() and w.destroy())
    return w


def sec_fields():
    f = []
    for i in (1, 2, 3):
        f += [(f"q{i}", f"Question {i}  (pick or type your own)", False, BANK[i - 1], BANK),
              (f"a{i}", "Answer", True, ""),
              (f"c{i}", "Confirm answer", True, "")]
    return f


def sec_from(v):
    return pm.SecurityQuestions.build([(v[f"q{i}"], v[f"a{i}"], v[f"c{i}"]) for i in (1, 2, 3)])


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Personal Password Manager")
        self.geometry("860x540")
        self.minsize(720, 460)
        st = ttk.Style()
        st.theme_use("vista" if "vista" in st.theme_names() else "clam")
        self.auth = pm.AuthManager()
        self.user = None
        self.body = ttk.Frame(self)
        self.body.pack(fill="both", expand=True)
        self.login_screen()

    def clear(self):
        for w in self.body.winfo_children():
            w.destroy()

    # ───────────────────────── auth screens ─────────────────────────
    def login_screen(self):
        self.user = None
        self.clear()
        f = ttk.Frame(self.body)
        f.place(relx=.5, rely=.5, anchor="center")
        ttk.Label(f, text="Personal Password Manager", font=("Segoe UI", 22, "bold")).pack()
        ttk.Label(f, text="Encrypt • Decrypt • Generate • Analyse • Store").pack(pady=(2, 20))
        for text, cmd in (("Log In", self.login_form), ("Sign Up", self.signup_form),
                          ("Forgot Master Password", self.forgot_form)):
            ttk.Button(f, text=text, width=32, command=cmd).pack(pady=5, ipady=4)

    def login_form(self):
        def ok(v):
            u, err = self.auth.try_login(v["email"], v["pwd"])
            if err:
                return err
            self.user = u
            self.after(10, self.dashboard)
        form(self, "Log In", [("email", "Email", False, ""),
                              ("pwd", "Master password", True, "")], ok, "Log In")

    def signup_form(self):
        def ok(v):
            sec, err = sec_from(v)
            if err:
                return err
            u, err = self.auth.try_signup(v["name"], v["email"], v["p1"], v["p2"], sec)
            if err:
                return err
            self.user = u
            self.after(10, self.dashboard)
        form(self, "Create Account",
             [("name", "Full name", False, ""), ("email", "Email", False, ""),
              ("p1", "Master password (min 6)", True, ""), ("p2", "Confirm password", True, "")]
             + sec_fields(), ok, "Create account",
             info="Pick 3 recovery questions. If you forget your master password you must "
                  "answer ALL of them to reset it.")

    def forgot_form(self):
        def ok(v):
            email = v["email"]
            qs, err = self.auth.recovery_questions(email)
            if err:
                return err

            def ok2(w):
                err2 = self.auth.try_recover(email, [w[f"a{i}"] for i in range(len(qs))],
                                             w["n1"], w["n2"])
                if err2:
                    return err2
                messagebox.showinfo("Done", "Master password reset. Your vault is untouched.\n"
                                            "Please log in.", parent=self)
            self.after(10, lambda: form(
                self, "Answer your security questions",
                [(f"a{i}", q, True, "") for i, q in enumerate(qs)]
                + [("n1", "New master password", True, ""), ("n2", "Confirm new password", True, "")],
                ok2, "Reset password", info="Answers are not case-sensitive."))
        form(self, "Forgot Master Password", [("email", "Account email", False, "")], ok, "Next")

    # ───────────────────────── dashboard ─────────────────────────
    def dashboard(self):
        self.clear()
        u = self.user
        top = ttk.Frame(self.body)
        top.pack(fill="x", padx=10, pady=8)
        ttk.Label(top, text=f"{u.name}   |   {u.email}", font=("Segoe UI", 11, "bold")).pack(side="left")
        ttk.Button(top, text="Logout", command=self.login_screen).pack(side="right")
        mb = ttk.Menubutton(top, text="Account")
        menu = tk.Menu(mb, tearoff=0)
        mb["menu"] = menu
        mb.pack(side="right", padx=6)
        for t, c in (("Change Master Password", self.change_pw), ("Recovery Questions", self.set_security),
                     ("Clear Entire Vault", self.clear_vault), ("Delete My Account", self.delete_account)):
            menu.add_command(label=t, command=c)
        ttk.Button(top, text="Tools", command=self.tools).pack(side="right")

        bar = ttk.Frame(self.body)
        bar.pack(fill="x", padx=10)
        ttk.Button(bar, text="+ Password", command=self.add_password).pack(side="left", padx=(0, 6))
        ttk.Button(bar, text="+ Secure Note", command=self.add_note).pack(side="left")
        self.q = tk.StringVar()
        self.q.trace_add("write", lambda *_: self.refresh())
        ttk.Entry(bar, textvariable=self.q, width=28).pack(side="right")
        ttk.Label(bar, text="Search:").pack(side="right", padx=6)

        cols = ("type", "title", "user", "backup")
        self.tree = ttk.Treeview(self.body, columns=cols, show="headings", selectmode="browse")
        for c, t, w in (("type", "Type", 90), ("title", "Title", 220), ("user", "Username", 260),
                        ("backup", "Backup codes", 150)):
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w)
        self.tree.pack(fill="both", expand=True, padx=10, pady=8)
        self.tree.bind("<Double-1>", lambda _e: self.reveal())

        act = ttk.Frame(self.body)
        act.pack(fill="x", padx=10, pady=(0, 10))
        for t, c in (("Reveal", self.reveal), ("Edit", self.edit), ("Backup Codes", self.backup_codes),
                     ("Delete", self.delete)):
            ttk.Button(act, text=t, command=c).pack(side="left", padx=(0, 6))
        self.refresh()
        if not u.has_security():
            messagebox.showwarning("No recovery questions",
                                   "You have no recovery questions yet.\nAdd them from Account → "
                                   "Recovery Questions so a forgotten master password can be recovered.",
                                   parent=self)

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        k = self.q.get().strip().lower()
        for i, e in enumerate(self.user.vault):
            if k and k not in e.title.lower() and k not in e.username.lower():
                continue
            if isinstance(e, pm.PasswordEntry):
                row = ("Password", e.title, e.username, e._backup_text())
            else:
                row = ("Note", e.title, e.get_masked_secret(), "")
            self.tree.insert("", "end", iid=str(i), values=row)

    def selected(self):
        s = self.tree.selection()
        if not s:
            messagebox.showinfo("Select an entry", "Click an entry in the list first.", parent=self)
            return None
        return self.user.vault[int(s[0])]

    def save(self):
        self.auth.persist()
        self.refresh()

    def master_check(self, then, title="Confirm master password"):
        def ok(v):
            if not self.user.check_password(v["p"]):
                return "Wrong master password."
            self.after(10, then)
        form(self, title, [("p", "Master password", True, "")], ok)

    # ── entries ───────────────────────────────────────────────
    def add_password(self):
        def ok(v):
            if not (v["t"] and v["u"] and v["p"]):
                return "Platform, username and password are required."
            e = pm.PasswordEntry(v["t"], v["u"], v["p"])
            e.add_backup_codes(v["b"].split(","))
            self.user.vault.append(e)
            self.save()
            p = v["p"]
            if pm.PasswordStrengthChecker.score(p) <= 2 or p.lower() in pm.PasswordLeakChecker.COMMON_PASSWORDS:
                self.after(10, lambda: messagebox.showwarning(
                    "Weak password", "Saved — but this password is weak or very common. Consider a stronger one.",
                    parent=self))
        form(self, "Add Password Entry",
             [("t", "Platform (e.g. Gmail)", False, ""), ("u", "Username / Email", False, ""),
              ("p", "Password", True, ""), ("b", "Backup codes (optional, comma-separated)", False, "")], ok, "Save")

    def add_note(self):
        def ok(v):
            if not (v["t"] and v["c"]):
                return "Title and content are required."
            self.user.vault.append(pm.NoteEntry(v["t"], v["c"]))
            self.save()
        form(self, "Add Secure Note", [("t", "Title", False, ""), ("c", "Content", False, "")], ok, "Save")

    def reveal(self):
        e = self.selected()
        if e is None:
            return

        def show():
            if isinstance(e, pm.PasswordEntry):
                pw = e.get_decrypted_password()
                text = (f"Title    : {e.title}\nUsername : {e.username}\nPassword : {pw}\n"
                        f"Backup   : {e._backup_text()}\nSaved on : {e.created_at[:24]}\n\n"
                        "(This window closes itself in 30 seconds.)")
                show_text(self, "Decrypted entry", text, copy=pw, auto_close=30, width=52, height=8)
            else:
                show_text(self, "Decrypted note", f"{e.title}\n\n{e.note_content}", copy=e.note_content,
                          auto_close=30, width=52, height=8)
        self.master_check(show)

    def edit(self):
        e = self.selected()
        if e is None:
            return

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
            fields = [("a", "Username / Email", False, e.username),
                      ("b", "New password (blank = keep)", True, "")]
        else:
            fields = [("a", "Title", False, e.title), ("b", "New content (blank = keep)", False, "")]
        form(self, "Edit Entry", fields, ok, "Update")

    def delete(self):
        e = self.selected()
        if e is not None and messagebox.askyesno("Delete", f"Delete '{e.title}'?", parent=self):
            self.user.vault.remove(e)
            self.save()

    # ── backup codes ──────────────────────────────────────────
    def backup_codes(self):
        e = self.selected()
        if e is None:
            return
        if not isinstance(e, pm.PasswordEntry):
            messagebox.showinfo("Backup codes", "Backup codes can only be added to password entries.", parent=self)
            return
        self.master_check(lambda: self.backup_window(e))

    def backup_window(self, e):
        w = tk.Toplevel(self)
        w.title(f"Backup codes — {e.title}")
        lb = tk.Listbox(w, width=44, height=12, font=MONO, exportselection=False)
        lb.pack(padx=10, pady=10)

        def render():
            lb.delete(0, "end")
            for code, used in e.get_backup_codes():
                lb.insert("end", f"[{'x' if used else ' '}] {code}" + ("   (used)" if used else ""))
            self.auth.persist()
            self.refresh()
        render()

        def add():
            def ok(v):
                n = e.add_backup_codes(v["c"].split(","))
                render()
                return None if n else "No new codes found (blank or duplicates)."
            form(w, "Add backup codes", [("c", "Codes (comma-separated)", False, "")], ok, "Add")

        def pick(action):
            s = lb.curselection()
            if not s:
                messagebox.showinfo("Select a code", "Click a code first.", parent=w)
                return
            action(s[0])
            render()

        def clear_all():
            if e.backup_codes and messagebox.askyesno("Delete all", "Delete ALL backup codes?", parent=w):
                e.clear_backup_codes()
                render()

        def copy_code():
            s = lb.curselection()
            if s:
                self.clipboard_clear()
                self.clipboard_append(e.get_backup_codes()[s[0]][0])
        bar = ttk.Frame(w)
        bar.pack(pady=(0, 10))
        for t, c in (("Add", add), ("Copy", copy_code), ("Mark used", lambda: pick(e.mark_backup_used)),
                     ("Delete", lambda: pick(e.delete_backup_code)), ("Delete all", clear_all),
                     ("Close", w.destroy)):
            ttk.Button(bar, text=t, command=c).pack(side="left", padx=3)

    # ── account ───────────────────────────────────────────────
    def change_pw(self):
        def ok(v):
            if not self.user.check_password(v["c"]):
                return "Current password is wrong."
            if not pm.InputValidator.is_valid_master_password(v["n"]):
                return "New password must be at least 6 characters."
            if v["n"] == v["c"]:
                return "New password must be different from the current one."
            if v["n"] != v["n2"]:
                return "Passwords don't match."
            self.user.change_master_password(v["n"])
            self.auth.persist()
            self.after(10, lambda: messagebox.showinfo("Done", "Master password updated.", parent=self))
        form(self, "Change Master Password", [("c", "Current password", True, ""),
                                              ("n", "New password", True, ""),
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
            self.after(10, lambda: messagebox.showinfo("Saved", "Recovery questions saved.", parent=self))
        form(self, "Recovery Questions", [("mp", "Master password", True, "")] + sec_fields(), ok, "Save",
             info="Saving replaces any questions you set before.")

    def clear_vault(self):
        def go():
            if messagebox.askyesno("Clear vault", "Delete ALL entries? This cannot be undone.", parent=self):
                self.user.clear_vault()
                self.save()
        self.master_check(go)

    def delete_account(self):
        def go():
            if messagebox.askyesno("Delete account", "Permanently delete your account and all data?", parent=self):
                self.auth.delete_account(self.user)
                self.login_screen()
        self.master_check(go)

    # ───────────────────────── tools ─────────────────────────
    def tools(self):
        w = tk.Toplevel(self)
        w.title("Tools")
        w.geometry("640x520")
        nb = ttk.Notebook(w)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        def out_box(parent):
            t = tk.Text(parent, height=14, font=MONO, wrap="word")
            t.pack(fill="both", expand=True, padx=8, pady=8)
            return t

        def put(t, text):
            t.config(state="normal")
            t.delete("1.0", "end")
            t.insert("1.0", text)
            t.config(state="disabled")

        # password check + generator
        f = ttk.Frame(nb)
        nb.add(f, text="Password")
        pw = ttk.Entry(f, width=40)
        pw.pack(pady=(10, 4))
        box = out_box(f)

        def check():
            p = pw.get()
            if p:
                put(box, pm.PasswordStrengthChecker.check(p) + captured(pm.PasswordLeakChecker.check, p))
        ttk.Button(f, text="Check strength", command=check).pack()
        opts = ttk.Frame(f)
        opts.pack(pady=4)
        ln = tk.IntVar(value=16)
        ttk.Label(opts, text="Length").pack(side="left")
        ttk.Spinbox(opts, from_=8, to=64, width=4, textvariable=ln).pack(side="left", padx=6)
        flags = []
        for t in ("A-Z", "a-z", "0-9", "#$%"):
            v = tk.BooleanVar(value=True)
            ttk.Checkbutton(opts, text=t, variable=v).pack(side="left", padx=3)
            flags.append(v)

        def gen():
            try:
                n = max(8, min(64, int(ln.get())))
            except (tk.TclError, ValueError):
                n = 16
            ps = [pm.PasswordGenerator.generate(n, *[v.get() for v in flags]) for _ in range(3)]
            pw.delete(0, "end")
            pw.insert(0, ps[0])
            put(box, "Generated passwords:\n\n" + "\n".join(ps) + "\n\n(The first one is in the box above.)")
        ttk.Button(f, text="Generate 3 passwords", command=gen).pack()

        # caesar
        f = ttk.Frame(nb)
        nb.add(f, text="Encrypt / Decrypt")
        key = tk.IntVar(value=7)
        r = ttk.Frame(f)
        r.pack(pady=10)
        ttk.Label(r, text="Key (1-26)").pack(side="left")
        ttk.Spinbox(r, from_=1, to=26, width=4, textvariable=key).pack(side="left", padx=6)
        src = ttk.Entry(f, width=60)
        src.pack()
        box2 = out_box(f)

        def run(enc):
            try:
                k = int(key.get())
                assert 1 <= k <= 26
            except (tk.TclError, ValueError, AssertionError):
                put(box2, "Key must be a number between 1 and 26.")
                return
            t = src.get()
            if not t:
                return
            if enc:
                put(box2, base64.b64encode(pm.apply_caesar_only(t, k, False).encode()).decode())
            else:
                try:
                    put(box2, pm.apply_caesar_only(base64.b64decode(t, validate=True).decode(), k, True))
                except Exception:
                    put(box2, "Decryption failed! Wrong key or invalid Base64 text.")
        b = ttk.Frame(f)
        b.pack(pady=6)
        ttk.Button(b, text="Encrypt", command=lambda: run(True)).pack(side="left", padx=4)
        ttk.Button(b, text="Decrypt", command=lambda: run(False)).pack(side="left", padx=4)

        # case converter
        f = ttk.Frame(nb)
        nb.add(f, text="Case Converter")
        modes = ["UPPERCASE", "lowercase", "Title Case", "camelCase", "snake_case", "kebab-case", "Reverse"]
        mode = ttk.Combobox(f, values=modes, state="readonly", width=20)
        mode.current(0)
        mode.pack(pady=10)
        src3 = ttk.Entry(f, width=60)
        src3.pack()
        box3 = out_box(f)
        ttk.Button(f, text="Convert", command=lambda: put(
            box3, pm.TextCaseConverter.convert(src3.get(), modes.index(mode.get()) + 1))).pack()

        # stats
        f = ttk.Frame(nb)
        nb.add(f, text="Vault Stats")
        box4 = out_box(f)
        put(box4, captured(pm.VaultStatsReport.print_report, self.user.vault) if self.user.vault
            else "Vault is empty — nothing to report.")


if __name__ == "__main__":
    App().mainloop()

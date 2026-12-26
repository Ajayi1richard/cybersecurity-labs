#!/usr/bin/env python3
"""CyberKit: a security console for the tools in this repository."""
import contextlib
import html
import importlib
import io
import os
import re
import sys
import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

HERE = os.path.dirname(os.path.abspath(__file__))
# key: (title, group, description, input label, input kind, default, buttons)
TOOLS = {
    "headerguard": ("HeaderGuard", "NETWORK", "Security headers and TLS", "Website", "text", "", ["Scan website"]),
    "reconkit": ("ReconKit", "NETWORK", "Recon report for systems you may test", "Domain or IP", "text", "", ["Run recon", "Recon + Nmap"]),
    "netwatch": ("NetWatch", "NETWORK", "Live connections on this computer", None, None, "", ["Inspect connections"]),
    "secretsniff": ("SecretSniff", "CODE & FILES", "Passwords and keys left in code", "Folder", "folder", "", ["Scan folder"]),
    "vulnscan": ("VulnScan", "CODE & FILES", "Known vulnerable dependencies", "requirements.txt or package-lock.json", "file", "", ["Scan dependencies"]),
    "filewatch": ("FileWatch", "CODE & FILES", "Added, changed and deleted files", "Folder", "folder", "", ["Save baseline", "Check changes"]),
    "loghunter": ("LogHunter", "DETECTION", "Attacks in SSH and web logs", "Log file", "file", "loghunter/samples/sample.log", ["Analyze log"]),
    "phishscan": ("PhishScan", "DETECTION", "Phishing signs in saved emails", "Email (.eml)", "file", "phishscan/samples/phish.eml", ["Analyze email"]),
}
MODULES = {}
for key in TOOLS:  # only tools that are present and importable are shown
    sys.path.insert(0, os.path.join(HERE, key))
    try:
        MODULES[key] = importlib.import_module(key)
    except ImportError:
        pass

LEVELS = ("critical", "high", "medium", "low")
THEMES = {
    "dark": dict(bg="#0b0f17", side="#111723", card="#151c2a", field="#1d2638", text="#e6eaf2",
                 muted="#8792a8", accent="#3b82f6", critical="#f43f5e", high="#fb7185",
                 medium="#fbbf24", low="#38bdf8"),
    "light": dict(bg="#f3f5f9", side="#ffffff", card="#ffffff", field="#e9edf5", text="#172033",
                  muted="#64708a", accent="#2563eb", critical="#be123c", high="#dc2626",
                  medium="#b45309", low="#0369a1"),
}
FONT = "Segoe UI" if sys.platform == "win32" else "DejaVu Sans"
MONO = "Consolas" if sys.platform == "win32" else "DejaVu Sans Mono"


def parse_findings(text):
    """Turn a tool's printed output into (severity, description) pairs."""
    found = []
    for line in text.splitlines():
        s = line.strip()
        tag = re.match(r"\[(CRITICAL|HIGH|MEDIUM|MODERATE|LOW|UNKNOWN)\] (.*)", s)
        web = re.match(r'"(high|medium|low): (.*?)",?$', s)
        change = re.match(r"(ADDED|CHANGED|DELETED): (.*)", s)
        if tag:
            level = {"moderate": "medium", "unknown": "low"}.get(tag[1].lower(), tag[1].lower())
            found.append((level, tag[2]))
        elif web:
            found.append((web[1], web[2]))
        elif change:
            level = {"ADDED": "low", "CHANGED": "medium", "DELETED": "high"}[change[1]]
            found.append((level, f"{change[1].title()} {change[2]}"))
        elif re.match(r"""['"].+['"]:\d+  """, s):
            found.append(("high", s))
    return sorted(found, key=lambda f: LEVELS.index(f[0]))


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("CyberKit Security Console")
        self.geometry("1180x740")
        self.minsize(980, 660)
        self.theme, self.busy, self.current = "dark", False, "dashboard"
        self.history, self.last = [], ("", "", [])  # tool, output, findings
        self.values = {k: tk.StringVar(value=os.path.join(HERE, t[5]) if t[5] else "")
                       for k, t in TOOLS.items()}
        self.build()

    # ---------- layout ----------
    def label(self, parent, text, size=10, color="text", bold=False):
        return tk.Label(parent, text=text, bg=parent["bg"], fg=self.c[color],
                        font=(FONT, size, "bold" if bold else "normal"))

    def button(self, parent, text, command, primary=False, **extra):
        bg = self.c["accent" if primary else "field"]
        fg = "white" if primary else self.c["text"]
        options = dict(bg=bg, fg=fg, activebackground=bg, activeforeground=fg, relief="flat",
                       bd=0, padx=14, pady=7, cursor="hand2", highlightthickness=0, font=(FONT, 10, "bold"))
        options.update(extra)
        return tk.Button(parent, text=text, command=command, **options)

    def build(self):
        for child in self.winfo_children():
            child.destroy()
        c = self.c = THEMES[self.theme]
        self.configure(bg=c["bg"])
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", bordercolor=c["field"], lightcolor=c["field"], darkcolor=c["field"])
        style.configure("Treeview", background=c["card"], fieldbackground=c["card"],
                        foreground=c["text"], rowheight=28, borderwidth=0, font=(FONT, 10))
        style.configure("Treeview.Heading", background=c["field"], foreground=c["muted"],
                        relief="flat", font=(FONT, 9, "bold"))
        style.map("Treeview", background=[("selected", c["accent"])], foreground=[("selected", "white")])
        style.configure("TNotebook", background=c["bg"], borderwidth=0)
        style.configure("TNotebook.Tab", background=c["bg"], foreground=c["muted"], padding=(14, 6), borderwidth=0)
        style.map("TNotebook.Tab", background=[("selected", c["card"])], foreground=[("selected", c["text"])])
        style.configure("Horizontal.TProgressbar", background=c["accent"], troughcolor=c["field"], borderwidth=0)

        side = tk.Frame(self, bg=c["side"], width=210)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        self.label(side, "🛡 CyberKit", 17, bold=True).pack(anchor="w", padx=18, pady=(18, 10))
        self.button(side, "☀  Light mode" if self.theme == "dark" else "🌙  Dark mode",
                    self.switch_theme).pack(side="bottom", fill="x", padx=14, pady=14)
        group = None
        for key in ["dashboard"] + sorted(MODULES, key=list(TOOLS).index):
            if key != "dashboard" and TOOLS[key][1] != group:
                group = TOOLS[key][1]
                self.label(side, group, 8, "muted", True).pack(anchor="w", padx=20, pady=(12, 2))
            on = key == self.current
            self.button(side, "Dashboard" if key == "dashboard" else TOOLS[key][0],
                        lambda k=key: self.open(k), primary=on, anchor="w", pady=4,
                        **({} if on else dict(bg=c["side"], activebackground=c["field"],
                                              fg=c["muted"]))).pack(fill="x", padx=14)

        status = tk.Frame(self, bg=c["side"])
        status.pack(side="bottom", fill="x")
        self.status = self.label(status, "Ready", 9, "muted")
        self.status.pack(side="left", padx=14, pady=5)
        self.progress = ttk.Progressbar(status, mode="indeterminate", length=160)
        self.progress.pack(side="right", padx=14)
        self.main = tk.Frame(self, bg=c["bg"], padx=22, pady=16)
        self.main.pack(fill="both", expand=True)
        self.dashboard() if self.current == "dashboard" else self.tool_page(self.current)

    def cards(self, counts):
        row = tk.Frame(self.main, bg=self.c["bg"])
        row.pack(fill="x", pady=12)
        for i, level in enumerate(LEVELS):
            card = tk.Frame(row, bg=self.c["card"], padx=16, pady=10,
                            highlightthickness=1, highlightbackground=self.c["field"])
            card.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 8, 0))
            row.columnconfigure(i, weight=1, uniform="card")
            self.label(card, level.upper(), 8, "muted", True).pack(anchor="w")
            self.label(card, str(counts[level]), 22, level, True).pack(anchor="w")

    def table(self, parent, columns, rows):
        tree = ttk.Treeview(parent, columns=columns, show="headings")
        for i, name in enumerate(columns):
            tree.heading(name, text=name.upper(), anchor="w")
            tree.column(name, width=640 if name == "finding" else 130, stretch=i == len(columns) - 1 or name == "finding")
        for tag in LEVELS:
            tree.tag_configure(tag, foreground=self.c[tag])
        for values, tag in rows:
            tree.insert("", "end", values=values, tags=(tag,))
        tree.pack(fill="both", expand=True)
        return tree

    def dashboard(self):
        self.label(self.main, "Security overview", 20, bold=True).pack(anchor="w")
        self.label(self.main, "Totals for this session", color="muted").pack(anchor="w")
        self.cards({level: sum(h[2][level] for h in self.history) for level in LEVELS})
        self.label(self.main, "Recent activity", 11, bold=True).pack(anchor="w", pady=(6, 6))
        rows = [((h[0], h[1], sum(h[2].values()), h[3]), "") for h in reversed(self.history)]
        self.table(self.main, ("time", "tool", "findings", "status"), rows)

    def tool_page(self, key):
        title, _, about, field, kind, _, actions = TOOLS[key]
        self.label(self.main, title, 20, bold=True).pack(anchor="w")
        self.label(self.main, about, color="muted").pack(anchor="w", pady=(0, 10))
        card = tk.Frame(self.main, bg=self.c["card"], padx=14, pady=12)
        card.pack(fill="x")
        if field:
            self.label(card, field, 9, "muted").pack(anchor="w")
            row = tk.Frame(card, bg=self.c["card"])
            row.pack(fill="x", pady=(3, 10))
            tk.Entry(row, textvariable=self.values[key], bg=self.c["field"], fg=self.c["text"],
                     insertbackground=self.c["text"], relief="flat", highlightthickness=0, font=(FONT, 11)
                     ).pack(side="left", fill="x", expand=True, ipady=6)
            if kind != "text":
                ask = filedialog.askopenfilename if kind == "file" else filedialog.askdirectory
                self.button(row, "Browse", lambda: self.values[key].set(ask() or self.values[key].get())
                            ).pack(side="left", padx=(8, 0))
        for action in actions:
            self.button(card, action, lambda a=action: self.start(key, a), primary=True,
                        state="disabled" if self.busy else "normal").pack(side="left", padx=(0, 8))
        shown = self.last[0] == title
        output, findings = self.last[1:] if shown else ("", [])
        if shown:
            self.button(card, "Export report", self.export).pack(side="right")
        self.cards({level: sum(f[0] == level for f in findings) for level in LEVELS})
        tabs = ttk.Notebook(self.main)
        tabs.pack(fill="both", expand=True)
        first = tk.Frame(tabs, bg=self.c["card"])
        second = tk.Frame(tabs, bg=self.c["card"])
        tabs.add(first, text="Findings")
        tabs.add(second, text="Full output")
        self.table(first, ("severity", "finding"), [((f[0].upper(), f[1]), f[0]) for f in findings])
        text = tk.Text(second, bg=self.c["card"], fg=self.c["text"], relief="flat", highlightthickness=0,
                       font=(MONO, 10), padx=12, pady=10, wrap="none")
        text.insert("end", output or "Run a scan to see results.")
        text.configure(state="disabled")
        text.pack(fill="both", expand=True)
        if shown and not findings:
            tabs.select(second)

    # ---------- actions ----------
    def open(self, key):
        self.current = key
        self.build()
        if self.busy:
            self.status.configure(text="Scan running...")
            self.progress.start(12)

    def switch_theme(self):
        self.theme = "light" if self.theme == "dark" else "dark"
        self.open(self.current)

    def arguments(self, key, action):
        value = self.values[key].get().strip()
        kind = TOOLS[key][4]
        if key == "netwatch":
            return []
        if not value:
            raise ValueError("Fill in the input first.")
        if kind == "folder" and not os.path.isdir(value):
            raise ValueError("Choose an existing folder.")
        if key == "filewatch":
            folder = os.path.abspath(value)
            command = "init" if action == "Save baseline" else "check"
            return [command, "--baseline", folder.rstrip("/\\") + ".baseline.json", "--", folder]
        if key == "reconkit":
            if not messagebox.askyesno("Permission", f"Do you own {value} or have written permission to scan it?"):
                return None
            extra = ["--nmap"] if "Nmap" in action else []
            return extra + ["--authorized", "--out", os.path.join(HERE, "reconkit", "reports"), "--", value]
        return ["--", value]

    def start(self, key, action):
        if self.busy:
            return
        try:
            args = self.arguments(key, action)
        except ValueError as e:
            messagebox.showinfo("CyberKit", str(e))
            return
        if args is None:
            return
        self.busy, result = True, []

        def work():
            buffer, code = io.StringIO(), 2
            with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
                try:
                    code = MODULES[key].main(args)
                except SystemExit:
                    pass
                except Exception as e:
                    print(f"error: {e}")
            result.extend((buffer.getvalue(), code))

        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        self.open(key)

        def poll():
            if worker.is_alive():
                self.after(100, poll)
                return
            output, code = result
            findings = parse_findings(output)
            title = TOOLS[key][0]
            self.busy, self.last = False, (title, output, findings)
            counts = {level: sum(f[0] == level for f in findings) for level in LEVELS}
            state = "Error or incomplete" if code == 2 else "Completed"
            self.history.append((datetime.now().strftime("%H:%M:%S"), title, counts, state))
            self.open(self.current)
            self.status.configure(text=f"{title}: {state}, {len(findings)} finding(s)")
        poll()

    def export(self):
        title, output, findings = self.last
        path = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML", "*.html")])
        if not path:
            return
        rows = "".join(f"<tr><td>{f[0].upper()}</td><td>{html.escape(f[1])}</td></tr>" for f in findings)
        try:
            with open(path, "w", encoding="utf-8") as out:
                out.write("<!doctype html><meta charset='utf-8'><style>body{font-family:sans-serif;margin:2em}"
                          "td{border:1px solid #ccc;padding:6px}pre{white-space:pre-wrap}</style>"
                          f"<h1>{title} report</h1><p>{datetime.now():%Y-%m-%d %H:%M}</p>"
                          f"<table>{rows}</table><h2>Full output</h2><pre>{html.escape(output)}</pre>")
        except OSError as e:
            messagebox.showerror("Export failed", str(e))


if __name__ == "__main__":
    App().mainloop()

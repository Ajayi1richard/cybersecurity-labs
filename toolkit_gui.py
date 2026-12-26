#!/usr/bin/env python3
"""Modern Cybersecurity Toolkit GUI for HeaderGuard, SecretSniff and FileWatch."""
import contextlib
import io
import os
import sys
import threading
import tkinter as tk
from tkinter import filedialog, ttk

HERE = os.path.dirname(os.path.abspath(__file__))
for tool in ("headerguard", "secretsniff", "filewatch"):
    sys.path.insert(0, os.path.join(HERE, tool))

import filewatch
import headerguard
import secretsniff

THEMES = {
    "dark": {
        "bg": "#0F172A",           # Slate 900
        "surface": "#1E293B",      # Slate 800
        "surface_alt": "#334155",  # Slate 700
        "border": "#334155",
        "text": "#F8FAFC",         # Slate 50
        "text_muted": "#94A3B8",   # Slate 400
        "accent": "#38BDF8",       # Sky 400
        "accent_hover": "#0EA5E9", # Sky 500
        "accent_text": "#0F172A",
        "console_bg": "#0B1120",
        "console_fg": "#E2E8F0",
        "entry_bg": "#0F172A",
        "success": "#34D399",
    },
    "light": {
        "bg": "#F1F5F9",           # Slate 100
        "surface": "#FFFFFF",      # White
        "surface_alt": "#E2E8F0",  # Slate 200
        "border": "#CBD5E1",       # Slate 300
        "text": "#0F172A",         # Slate 900
        "text_muted": "#64748B",   # Slate 500
        "accent": "#0284C7",       # Sky 600
        "accent_hover": "#0369A1", # Sky 700
        "accent_text": "#FFFFFF",
        "console_bg": "#F8FAFC",
        "console_fg": "#0F172A",
        "entry_bg": "#FFFFFF",
        "success": "#059669",
    },
}


def run_tool(func, args):
    """Run a tool's command line entry point and capture what it prints."""
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
        try:
            func(args)
        except SystemExit:
            pass
        except Exception as e:
            print(f"error: {e}")
    return buffer.getvalue()


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Cybersecurity Toolkit")
        self.geometry("860x600")
        self.minsize(700, 480)

        self.theme_name = "dark"
        self.buttons = []
        self.style = ttk.Style(self)
        self.style.theme_use("clam")

        # Main container
        self.container = ttk.Frame(self, style="App.TFrame", padding=(20, 16, 20, 12))
        self.container.pack(fill="both", expand=True)

        self._build_header()
        self._build_tabs()
        self._build_console()
        self._build_statusbar()

        self.apply_theme("dark")

    def _build_header(self):
        header = ttk.Frame(self.container, style="App.TFrame")
        header.pack(fill="x", pady=(0, 14))

        left = ttk.Frame(header, style="App.TFrame")
        left.pack(side="left")

        ttk.Label(left, text="Cybersecurity Toolkit", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            left,
            text="HeaderGuard  •  SecretSniff  •  FileWatch",
            style="Subtitle.TLabel",
        ).pack(anchor="w", pady=(2, 0))

        self.theme_btn = ttk.Button(
            header,
            text="Light Mode",
            style="Ghost.TButton",
            command=self.toggle_theme,
            cursor="hand2",
        )
        self.theme_btn.pack(side="right", pady=4)

    def _build_tabs(self):
        self.tabs = ttk.Notebook(self.container, style="Modern.TNotebook")
        self.tabs.pack(fill="x", pady=(0, 14))

        # HeaderGuard tab
        web = self._add_tab("HeaderGuard", "Inspect HTTP security headers for a website.")
        self.site = self._field(web, "Website", "github.com")
        self._action_button(
            web,
            "Scan",
            lambda: self.run(headerguard.main, ["--", self.site.get().strip()]),
            primary=True,
        )

        # SecretSniff tab
        secrets = self._add_tab("SecretSniff", "Scan a local folder for exposed secrets and keys.")
        self.code = self._field(secrets, "Folder", "", browse=True)
        self._action_button(
            secrets,
            "Scan",
            lambda: self.folder_run(self.code, secretsniff.main, lambda d: ["--", d]),
            primary=True,
        )

        # FileWatch tab
        watch = self._add_tab("FileWatch", "Create a file integrity baseline or check for changes.")
        self.watched = self._field(watch, "Folder", "", browse=True)
        for label, command, is_primary in (
            ("Save baseline", "init", False),
            ("Check changes", "check", True),
        ):
            self._action_button(
                watch,
                label,
                lambda c=command: self.folder_run(
                    self.watched,
                    filewatch.main,
                    lambda d: [c, "--baseline", d.rstrip("/\\") + ".baseline.json", "--", d],
                ),
                primary=is_primary,
            )

    def _add_tab(self, title, description):
        card = ttk.Frame(self.tabs, style="Card.TFrame", padding=(16, 14))
        self.tabs.add(card, text=f"  {title}  ")

        ttk.Label(card, text=description, style="CardSub.TLabel").pack(anchor="w", pady=(0, 10))
        row = ttk.Frame(card, style="Card.TFrame")
        row.pack(fill="x")
        return row

    def _field(self, frame, label, default, browse=False):
        ttk.Label(frame, text=label, style="Card.TLabel").pack(side="left", padx=(0, 10))
        value = tk.StringVar(value=default)
        entry = ttk.Entry(frame, textvariable=value, style="Modern.TEntry")
        entry.pack(side="left", fill="x", expand=True, padx=(0, 8), ipady=5)
        if browse:
            btn = ttk.Button(
                frame,
                text="Browse...",
                style="Secondary.TButton",
                command=lambda: value.set(filedialog.askdirectory() or value.get()),
                cursor="hand2",
            )
            btn.pack(side="left", padx=(0, 8))
        return value

    def _action_button(self, frame, label, action, primary=False):
        style = "Accent.TButton" if primary else "Secondary.TButton"
        b = ttk.Button(frame, text=label, style=style, command=action, cursor="hand2")
        b.pack(side="left", padx=(4, 0))
        self.buttons.append(b)
        return b

    def _build_console(self):
        console_header = ttk.Frame(self.container, style="App.TFrame")
        console_header.pack(fill="x", pady=(0, 6))

        ttk.Label(console_header, text="OUTPUT CONSOLE", style="Section.TLabel").pack(side="left")

        ttk.Button(
            console_header,
            text="Clear",
            style="Mini.TButton",
            command=lambda: self.show(""),
            cursor="hand2",
        ).pack(side="right", padx=(6, 0))
        ttk.Button(
            console_header,
            text="Copy",
            style="Mini.TButton",
            command=self.copy_output,
            cursor="hand2",
        ).pack(side="right")

        self.console_border = tk.Frame(self.container, bd=1, relief="flat", highlightthickness=1)
        self.console_border.pack(fill="both", expand=True)

        self.scrollbar = ttk.Scrollbar(
            self.console_border, orient="vertical", style="Modern.Vertical.TScrollbar"
        )
        self.output = tk.Text(
            self.console_border,
            font=("Consolas", 10),
            state="disabled",
            wrap="word",
            borderwidth=0,
            highlightthickness=0,
            padx=12,
            pady=10,
            yscrollcommand=self.scrollbar.set,
        )
        self.scrollbar.config(command=self.output.yview)

        self.scrollbar.pack(side="right", fill="y")
        self.output.pack(side="left", fill="both", expand=True)

    def _build_statusbar(self):
        bar = ttk.Frame(self.container, style="App.TFrame")
        bar.pack(fill="x", pady=(8, 0))
        self.status_var = tk.StringVar(value="Ready")
        ttk.Label(bar, textvariable=self.status_var, style="Subtitle.TLabel").pack(side="left")

    def toggle_theme(self):
        next_theme = "light" if self.theme_name == "dark" else "dark"
        self.apply_theme(next_theme)

    def apply_theme(self, name):
        self.theme_name = name
        t = THEMES[name]
        s = self.style

        self.configure(bg=t["bg"])
        self.theme_btn.configure(text="Light Mode" if name == "dark" else "Dark Mode")

        # Frames
        s.configure("App.TFrame", background=t["bg"])
        s.configure("Card.TFrame", background=t["surface"])

        # Labels
        s.configure("Title.TLabel", background=t["bg"], foreground=t["text"], font=("Segoe UI", 16, "bold"))
        s.configure("Subtitle.TLabel", background=t["bg"], foreground=t["text_muted"], font=("Segoe UI", 9))
        s.configure("Section.TLabel", background=t["bg"], foreground=t["text_muted"], font=("Segoe UI", 8, "bold"))
        s.configure("Card.TLabel", background=t["surface"], foreground=t["text"], font=("Segoe UI", 10))
        s.configure("CardSub.TLabel", background=t["surface"], foreground=t["text_muted"], font=("Segoe UI", 9))

        # Notebook (tabs)
        s.configure("Modern.TNotebook", background=t["bg"], borderwidth=0, tabmargins=(0, 0, 0, 0))
        s.configure(
            "Modern.TNotebook.Tab",
            background=t["surface_alt"],
            foreground=t["text_muted"],
            padding=(12, 7),
            borderwidth=0,
            font=("Segoe UI", 9, "bold"),
        )
        s.map(
            "Modern.TNotebook.Tab",
            background=[("selected", t["surface"]), ("active", t["surface"])],
            foreground=[("selected", t["accent"]), ("active", t["text"])],
        )

        # Entry
        s.configure(
            "Modern.TEntry",
            fieldbackground=t["entry_bg"],
            foreground=t["text"],
            insertcolor=t["text"],
            bordercolor=t["border"],
            lightcolor=t["border"],
            darkcolor=t["border"],
            padding=(8, 4),
        )
        s.map("Modern.TEntry", bordercolor=[("focus", t["accent"])])

        # Buttons
        s.configure(
            "Accent.TButton",
            background=t["accent"],
            foreground=t["accent_text"],
            borderwidth=0,
            padding=(16, 7),
            font=("Segoe UI", 9, "bold"),
        )
        s.map(
            "Accent.TButton",
            background=[("active", t["accent_hover"]), ("disabled", t["surface_alt"])],
            foreground=[("disabled", t["text_muted"])],
        )

        s.configure(
            "Secondary.TButton",
            background=t["surface_alt"],
            foreground=t["text"],
            borderwidth=0,
            padding=(12, 7),
            font=("Segoe UI", 9),
        )
        s.map(
            "Secondary.TButton",
            background=[("active", t["border"]), ("disabled", t["surface_alt"])],
            foreground=[("disabled", t["text_muted"])],
        )

        s.configure(
            "Ghost.TButton",
            background=t["surface"],
            foreground=t["text"],
            borderwidth=1,
            bordercolor=t["border"],
            padding=(12, 6),
            font=("Segoe UI", 9),
        )
        s.map("Ghost.TButton", background=[("active", t["surface_alt"])])

        s.configure(
            "Mini.TButton",
            background=t["surface"],
            foreground=t["text_muted"],
            borderwidth=0,
            padding=(8, 3),
            font=("Segoe UI", 8),
        )
        s.map("Mini.TButton", background=[("active", t["surface_alt"])], foreground=[("active", t["text"])])

        # Scrollbar
        s.configure(
            "Modern.Vertical.TScrollbar",
            background=t["surface_alt"],
            troughcolor=t["console_bg"],
            bordercolor=t["console_bg"],
            arrowcolor=t["text_muted"],
            relief="flat",
        )

        # Console widget
        self.console_border.configure(highlightbackground=t["border"], highlightcolor=t["accent"], bg=t["console_bg"])
        self.output.configure(
            bg=t["console_bg"],
            fg=t["console_fg"],
            insertbackground=t["text"],
            selectbackground=t["accent"],
            selectforeground=t["accent_text"],
        )

    def copy_output(self):
        text = self.output.get("1.0", "end-1c")
        if text:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.status_var.set("Output copied to clipboard.")

    def show(self, text):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("end", text)
        self.output.configure(state="disabled")

    def folder_run(self, value, func, make_args):
        folder = value.get().strip()
        if not os.path.isdir(folder):
            self.show("Choose a folder first.")
            self.status_var.set("No folder selected.")
            return
        self.run(func, make_args(os.path.abspath(folder)))

    def run(self, func, args):
        # A worker thread keeps the window responsive during slow scans.
        for b in self.buttons:
            b.state(["disabled"])
        self.status_var.set("Running scan...")
        self.show("Working...")
        result = []
        worker = threading.Thread(target=lambda: result.append(run_tool(func, args)), daemon=True)
        worker.start()

        def poll():
            if worker.is_alive():
                self.after(100, poll)
                return
            self.show(result[0] if result else "Scan failed.")
            self.status_var.set("Ready")
            for b in self.buttons:
                b.state(["!disabled"])

        poll()


if __name__ == "__main__":
    App().mainloop()
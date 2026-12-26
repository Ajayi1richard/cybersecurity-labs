#!/usr/bin/env python3
"""One window for HeaderGuard, SecretSniff and FileWatch."""
import contextlib
import io
import os
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

HERE = os.path.dirname(os.path.abspath(__file__))
for tool in ("headerguard", "secretsniff", "filewatch", "loghunter", "vulnscan", "reconkit"):
    sys.path.insert(0, os.path.join(HERE, tool))

import filewatch
import headerguard
import loghunter
import reconkit
import secretsniff
import vulnscan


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


THEMES = {
    "dark": dict(bg="#0f1117", side="#161922", card="#1c202b", field="#11141c", text="#e8eaf0",
                 muted="#8b93a7", accent="#6366f1", hover="#4f52d9", high="#f87171",
                 medium="#fbbf24", low="#60a5fa", good="#34d399"),
    "light": dict(bg="#f4f5f9", side="#ffffff", card="#ffffff", field="#eef0f6", text="#1b1f2a",
                  muted="#667085", accent="#4f46e5", hover="#4338ca", high="#dc2626",
                  medium="#b45309", low="#2563eb", good="#047857"),
}
FONT = "Segoe UI" if sys.platform == "win32" else "DejaVu Sans"
MONO = "Consolas" if sys.platform == "win32" else "DejaVu Sans Mono"


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Cybersecurity Toolkit")
        self.geometry("960x620")
        self.minsize(760, 480)
        self.theme = "dark"
        self.styled = []  # (widget, {option: theme colour name})
        self.buttons, self.pages, self.nav = [], {}, {}

        side = self.style(tk.Frame(self, width=200), bg="side")
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        self.label(side, "🛡  CyberKit", 17, "text", "side", bold=True).pack(anchor="w", padx=18, pady=(22, 24))
        self.toggle = self.flat(side, "", self.switch_theme, "field", "text")
        self.toggle.pack(side="bottom", fill="x", padx=14, pady=18)

        main = self.style(tk.Frame(self), bg="bg")
        main.pack(side="left", fill="both", expand=True)
        self.holder = self.style(tk.Frame(main), bg="bg")
        self.holder.pack(fill="x", padx=24, pady=(22, 12))

        card, self.site = self.page(side, "HeaderGuard", "Check a website's security headers and TLS", "Website", "github.com")
        self.action(card, "Scan website", lambda: self.run(headerguard.main, ["--", self.site.get().strip()]))

        card, self.code = self.page(side, "SecretSniff", "Find passwords and keys left in code", "Folder", "", True)
        self.action(card, "Scan folder", lambda: self.folder_run(self.code, secretsniff.main, lambda d: ["--", d]))

        card, self.watched = self.page(side, "FileWatch", "Detect added, changed and deleted files", "Folder", "", True)
        for label, command in (("Save baseline", "init"), ("Check changes", "check")):
            self.action(card, label, lambda c=command: self.folder_run(
                self.watched, filewatch.main,
                lambda d: [c, "--baseline", d.rstrip("/\\") + ".baseline.json", "--", d]))

        card, self.log = self.page(side, "LogHunter", "Detect attacks in SSH and web logs", "Log file",
                                   os.path.join(HERE, "loghunter", "samples", "sample.log"), "file")
        self.action(card, "Analyze log", lambda: self.run(loghunter.main, ["--", self.log.get().strip()]))

        card, self.deps = self.page(side, "VulnScan", "Find known vulnerabilities in dependencies",
                                    "requirements.txt or package-lock.json",
                                    os.path.join(HERE, "vulnscan", "samples", "requirements.txt"), "file")
        self.action(card, "Scan dependencies", lambda: self.run(vulnscan.main, ["--", self.deps.get().strip()]))

        card, self.recon_target = self.page(side, "ReconKit", "Recon report for systems you may test",
                                            "Domain or IP", "")
        self.action(card, "Run recon", lambda: self.run_recon([]))
        self.action(card, "Recon + Nmap", lambda: self.run_recon(["--nmap"]))

        self.label(main, "Results", 11, "muted", "bg", bold=True).pack(anchor="w", padx=24)
        box = self.style(tk.Frame(main), bg="card")
        box.pack(fill="both", expand=True, padx=24, pady=(6, 22))
        self.output = self.style(tk.Text(box, font=(MONO, 10), relief="flat", bd=0, padx=16, pady=14,
                                         wrap="word", highlightthickness=0, state="disabled"),
                                 bg="card", fg="text")
        self.output.pack(fill="both", expand=True)

        self.open_page("HeaderGuard")
        self.apply_theme()
        self.show("Pick a tool and run a scan.")

    def style(self, widget, **roles):
        self.styled.append((widget, roles))
        return widget

    def label(self, parent, text, size, fg, bg, bold=False):
        font = (FONT, size, "bold" if bold else "normal")
        return self.style(tk.Label(parent, text=text, font=font), fg=fg, bg=bg)

    def flat(self, parent, text, command, bg, fg):
        b = tk.Button(parent, text=text, command=command, font=(FONT, 10, "bold"),
                      relief="flat", bd=0, padx=16, pady=8, cursor="hand2", highlightthickness=0)
        return self.style(b, bg=bg, fg=fg, activebackground="hover" if bg == "accent" else bg,
                          activeforeground=fg)

    def page(self, side, name, subtitle, field, default, browse=False):
        self.nav[name] = self.flat(side, name, lambda: self.open_page(name), "side", "muted")
        self.nav[name].configure(anchor="w")
        self.nav[name].pack(fill="x", padx=14, pady=3)
        page = self.pages[name] = self.style(tk.Frame(self.holder), bg="bg")
        self.label(page, name, 20, "text", "bg", bold=True).pack(anchor="w")
        self.label(page, subtitle, 10, "muted", "bg").pack(anchor="w", pady=(0, 14))
        card = self.style(tk.Frame(page, padx=16, pady=14), bg="card")
        card.pack(fill="x")
        self.label(card, field, 9, "muted", "card").pack(anchor="w")
        row = self.style(tk.Frame(card), bg="card")
        row.pack(fill="x", pady=(4, 12))
        value = tk.StringVar(value=default)
        entry = self.style(tk.Entry(row, textvariable=value, font=(FONT, 11), relief="flat",
                                    highlightthickness=1),
                           bg="field", fg="text", insertbackground="text",
                           highlightbackground="field", highlightcolor="accent")
        entry.pack(side="left", fill="x", expand=True, ipady=7)
        if browse:
            self.flat(row, "Browse", lambda: value.set((filedialog.askopenfilename() if browse == "file" else filedialog.askdirectory()) or value.get()),
                      "field", "text").pack(side="left", padx=(8, 0))
        return card, value

    def action(self, card, text, command):
        b = self.flat(card, text, command, "accent", "text")
        self.styled[-1] = (b, dict(bg="accent", activebackground="hover"))
        b.configure(fg="white", activeforeground="white", disabledforeground="#c7c9f5")
        b.pack(side="left", padx=(0, 8))
        self.buttons.append(b)

    def open_page(self, name):
        for page in self.pages.values():
            page.pack_forget()
        self.pages[name].pack(fill="x")
        self.current = name
        self.paint_nav()

    def paint_nav(self):
        c = THEMES[self.theme]
        for name, b in self.nav.items():
            on = name == self.current
            bg = c["accent"] if on else c["side"]
            fg = "white" if on else c["muted"]
            b.configure(bg=bg, fg=fg, activebackground=bg, activeforeground=fg)

    def switch_theme(self):
        self.theme = "light" if self.theme == "dark" else "dark"
        self.apply_theme()

    def apply_theme(self):
        c = THEMES[self.theme]
        for widget, roles in self.styled:
            widget.configure(**{option: c[role] for option, role in roles.items()})
        for tag in ("high", "medium", "low", "good"):
            self.output.tag_configure(tag, foreground=c[tag])
        self.toggle.configure(text="☀  Light mode" if self.theme == "dark" else "🌙  Dark mode")
        self.paint_nav()

    def show(self, text):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        for line in text.strip().splitlines():
            tag = ""
            if "[CRITICAL]" in line or "[HIGH]" in line or line.startswith(("DELETED", "error")):
                tag = "high"
            elif "[MEDIUM]" in line or "[MODERATE]" in line or line.startswith("CHANGED"):
                tag = "medium"
            elif "[LOW]" in line or line.startswith("ADDED"):
                tag = "low"
            elif line.startswith(("Grade A", "Grade B", "0 ", "Saved")):
                tag = "good"
            self.output.insert("end", line + "\n", tag)
        self.output.configure(state="disabled")

    def run_recon(self, extra):
        target = self.recon_target.get().strip()
        if not target:
            self.show("Enter a domain or IP first.")
        elif messagebox.askyesno("Permission", f"Do you own {target} or have written permission to scan it?"):
            self.run(reconkit.main, extra + ["--authorized", "--out",
                     os.path.join(HERE, "reconkit", "reports"), "--", target])

    def folder_run(self, value, func, make_args):
        folder = value.get().strip()
        if not os.path.isdir(folder):
            self.show("Choose a folder first.")
            return
        self.run(func, make_args(os.path.abspath(folder)))

    def run(self, func, args):
        # A worker thread keeps the window responsive during slow scans.
        for b in self.buttons:
            b.configure(state="disabled")
        self.show("Working...")
        result = []
        worker = threading.Thread(target=lambda: result.append(run_tool(func, args)), daemon=True)
        worker.start()

        def poll():
            if worker.is_alive():
                self.after(100, poll)
                return
            self.show(result[0] if result else "Scan failed.")
            for b in self.buttons:
                b.configure(state="normal")
        poll()


if __name__ == "__main__":
    App().mainloop()

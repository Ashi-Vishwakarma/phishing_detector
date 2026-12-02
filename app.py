"""
app.py - Tkinter desktop front-end for the Phishing Email & URL Detection System.

Run:  python app.py
"""

from __future__ import annotations

import json
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import List, Optional

import analyzer
import ml_model

COLORS = {"PHISHING": "#c62828", "SUSPICIOUS": "#ef6c00", "LIKELY SAFE": "#2e7d32"}
SEV_TAG = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}

SAMPLE_PHISH = """From: "PayPal Support <security@paypal.com>" <service@paypal-secure-alert.tk>
Reply-To: helpdesk@mail-collector.xyz
Return-Path: <bounce@mail-collector.xyz>
Subject: URGENT: Your account has been suspended
Authentication-Results: spf=fail; dkim=none; dmarc=fail

Dear Customer,

We detected unauthorized activity on your account. Your account will be
permanently closed within 24 hours unless you verify your password and
confirm your account details.

<a href="http://paypal-secure-alert.tk/login/verify.php?id=8841">https://www.paypal.com/security</a>

Act now to avoid suspension!
"""


class PhishingApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Phishing Email & URL Detection System (v2.0)")
        self.geometry("1080x780")
        self.minsize(880, 640)

        self.blacklist = analyzer.load_blacklist()
        self.allowlist = analyzer.load_allowlist()
        self.url_model = None
        self.email_model = None
        self.current_attachments: List[analyzer.AttachmentInfo] = []
        self.last_report = None

        self.mode = tk.StringVar(value="auto")
        self.use_ml = tk.BooleanVar(value=True)
        self.use_online = tk.BooleanVar(value=False)
        self.status = tk.StringVar(value="Loading ML models...")

        self._build_ui()
        threading.Thread(target=self._load_models, daemon=True).start()

    # ------------------------------------------------------------------ UI
    def _build_ui(self):
        style = ttk.Style(self)
        style.configure("Verdict.TLabel", font=("Segoe UI", 20, "bold"))
        style.configure("Score.TLabel", font=("Segoe UI", 11, "bold"))
        style.configure("Sub.TLabel", font=("Segoe UI", 9))

        root = ttk.Frame(self, padding=10)
        root.pack(fill="both", expand=True)

        # Input area
        inp = ttk.LabelFrame(root, text="Paste an email (with or without headers) or a URL")
        inp.pack(fill="both", expand=False)
        self.input_text = tk.Text(inp, height=10, wrap="word", font=("Consolas", 10), undo=True)
        sb = ttk.Scrollbar(inp, command=self.input_text.yview)
        self.input_text.configure(yscrollcommand=sb.set)
        self.input_text.pack(side="left", fill="both", expand=True, padx=(6, 0), pady=6)
        sb.pack(side="right", fill="y", pady=6, padx=(0, 6))

        # Controls
        ctl = ttk.Frame(root)
        ctl.pack(fill="x", pady=8)
        self.analyze_btn = ttk.Button(ctl, text="Analyze", command=self.run_analysis)
        self.analyze_btn.pack(side="left")
        ttk.Button(ctl, text="Load .eml", command=self.load_eml).pack(side="left", padx=4)
        ttk.Button(ctl, text="Batch Folder", command=self.batch_scan).pack(side="left", padx=4)
        ttk.Button(ctl, text="Load Sample", command=self.load_sample).pack(side="left", padx=4)
        ttk.Button(ctl, text="Export JSON", command=self.export_json).pack(side="left", padx=4)
        ttk.Button(ctl, text="Clear", command=self.clear).pack(side="left", padx=4)
        ttk.Separator(ctl, orient="vertical").pack(side="left", fill="y", padx=8)
        for label, val in (("Auto", "auto"), ("Email", "email"), ("URL", "url")):
            ttk.Radiobutton(ctl, text=label, value=val, variable=self.mode).pack(side="left", padx=2)

        self.online_check = ttk.Checkbutton(ctl, text="Online checks (DNS/TLS/RDAP)", variable=self.use_online)
        self.online_check.pack(side="right", padx=(8, 0))
        self.ml_check = ttk.Checkbutton(ctl, text="Use ML", variable=self.use_ml)
        self.ml_check.pack(side="right")

        # Verdict panel
        vp = ttk.Frame(root)
        vp.pack(fill="x", pady=(2, 6))
        left_vp = ttk.Frame(vp)
        left_vp.pack(side="left", anchor="w")
        self.verdict_lbl = ttk.Label(left_vp, text="No analysis yet", style="Verdict.TLabel")
        self.verdict_lbl.pack(anchor="w")
        self.subscore_lbl = ttk.Label(left_vp, text="Subscores: -", style="Sub.TLabel", foreground="#444444")
        self.subscore_lbl.pack(anchor="w")

        right = ttk.Frame(vp)
        right.pack(side="right", fill="x", expand=True, padx=(30, 0))
        self.score_lbl = ttk.Label(right, text="Risk score: -", style="Score.TLabel")
        self.score_lbl.pack(anchor="e")
        self.bar = ttk.Progressbar(right, maximum=100, length=320)
        self.bar.pack(fill="x")

        # Results notebook
        nb = ttk.Notebook(root)
        nb.pack(fill="both", expand=True)

        tab1 = ttk.Frame(nb)
        nb.add(tab1, text="Indicators")
        self.tree = self._make_tree(
            tab1,
            ("rule", "sev", "cat", "msg", "ev", "pts"),
            ("Rule", "Severity", "Category", "Detail", "Evidence", "Points"),
            (75, 75, 120, 440, 180, 55),
        )

        tab2 = ttk.Frame(nb)
        nb.add(tab2, text="URLs Found")
        self.url_tree = self._make_tree(
            tab2,
            ("score", "ml", "reg", "url", "notes"),
            ("Score", "ML Prob.", "Domain", "URL", "Top Indicator"),
            (55, 70, 150, 340, 300),
        )
        self.url_tree.bind("<Double-1>", self._on_url_dblclick)

        tab3 = ttk.Frame(nb)
        nb.add(tab3, text="Headers & Auth")
        self.hdr_text = tk.Text(tab3, wrap="word", font=("Consolas", 10), state="disabled")
        hsb = ttk.Scrollbar(tab3, command=self.hdr_text.yview)
        self.hdr_text.configure(yscrollcommand=hsb.set)
        self.hdr_text.pack(side="left", fill="both", expand=True)
        hsb.pack(side="right", fill="y")

        tab4 = ttk.Frame(nb)
        nb.add(tab4, text="Attachments")
        self.att_tree = self._make_tree(
            tab4,
            ("name", "ctype", "size", "risk", "notes", "sha"),
            ("Filename", "Content-Type", "Bytes", "Risk", "Findings", "SHA-256"),
            (180, 140, 75, 55, 290, 200),
        )

        for t in (self.tree, self.url_tree, self.att_tree):
            t.tag_configure("critical", foreground="#8e0000", font=("Segoe UI", 9, "bold"))
            t.tag_configure("high", foreground="#c62828")
            t.tag_configure("medium", foreground="#ef6c00")
            t.tag_configure("low", foreground="#6d6d00")
            t.tag_configure("info", foreground="#555555")

        ttk.Label(root, textvariable=self.status, relief="sunken", anchor="w").pack(fill="x", pady=(8, 0))

    @staticmethod
    def _make_tree(parent, cols, headings, widths):
        tree = ttk.Treeview(parent, columns=cols, show="headings", height=8)
        for c, h, w in zip(cols, headings, widths):
            tree.heading(c, text=h)
            tree.column(c, width=w, anchor="w", stretch=(c in ("msg", "url", "notes")))
        sb = ttk.Scrollbar(parent, command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        return tree

    # -------------------------------------------------------------- Actions
    def _load_models(self):
        try:
            self.url_model = ml_model.load_or_train()
            self.email_model = ml_model.load_or_train_email()
        except Exception:
            self.url_model = None
            self.email_model = None
        ok = self.url_model is not None
        msg = "Ready. URL & Email ML models loaded." if ok else "Ready (ML unavailable - install scikit-learn)."
        self.after(0, lambda: self.status.set(
            f"{msg}  Blacklist: {len(self.blacklist)} | Allowlist: {len(self.allowlist)}"
        ))
        if not ok:
            self.after(0, lambda: (self.use_ml.set(False), self.ml_check.state(["disabled"])))

    def load_eml(self):
        path = filedialog.askopenfilename(filetypes=[("Email files", "*.eml"), ("All files", "*.*")])
        if not path:
            return
        try:
            text, atts = analyzer.parse_eml_bytes(Path(path).read_bytes())
        except Exception as exc:
            messagebox.showerror("Error", f"Could not read file:\n{exc}")
            return
        self.current_attachments = atts
        self.input_text.delete("1.0", "end")
        self.input_text.insert("1.0", text)
        self.mode.set("email")
        self.run_analysis()

    def load_sample(self):
        self.current_attachments = []
        self.input_text.delete("1.0", "end")
        self.input_text.insert("1.0", SAMPLE_PHISH)
        self.mode.set("auto")

    def clear(self):
        self.current_attachments = []
        self.last_report = None
        self.input_text.delete("1.0", "end")
        for t in (self.tree, self.url_tree, self.att_tree):
            t.delete(*t.get_children())
        self.hdr_text.config(state="normal")
        self.hdr_text.delete("1.0", "end")
        self.hdr_text.config(state="disabled")
        self.verdict_lbl.config(text="No analysis yet", foreground="")
        self.score_lbl.config(text="Risk score: -")
        self.subscore_lbl.config(text="Subscores: -")
        self.bar["value"] = 0

    def run_analysis(self):
        content = self.input_text.get("1.0", "end").strip()
        if not content:
            messagebox.showinfo("Nothing to analyze", "Paste an email or URL first.")
            return
        u_model = self.url_model if self.use_ml.get() else None
        e_model = self.email_model if self.use_ml.get() else None
        online = self.use_online.get()
        mode = self.mode.get()
        if mode == "auto":
            mode = "url" if analyzer.looks_like_url(content) else "email"

        self.analyze_btn.state(["disabled"])
        self.status.set(f"Analyzing ({mode} mode{', online checks enabled' if online else ''})...")
        atts = list(self.current_attachments) if mode == "email" else []

        def worker():
            if mode == "url":
                rep = analyzer.analyze_url(
                    content.split()[0], blacklist=self.blacklist, ml_model=u_model,
                    allowlist=self.allowlist, online=online,
                )
                self.after(0, lambda: self._finish_url(rep))
            else:
                rep = analyzer.analyze_email(
                    content, blacklist=self.blacklist, ml_model=u_model, email_ml_model=e_model,
                    allowlist=self.allowlist, attachments=atts, online=online,
                )
                self.after(0, lambda: self._finish_email(rep))

        threading.Thread(target=worker, daemon=True).start()

    def _finish_url(self, rep: analyzer.UrlReport):
        self.last_report = rep
        self.analyze_btn.state(["!disabled"])
        self._show(rep.score, rep.verdict, rep.findings, [rep], {}, {}, None, [])
        self.status.set(f"Analysis complete (URL mode). Score: {rep.score}/100")

    def _finish_email(self, rep: analyzer.EmailReport):
        self.last_report = rep
        self.analyze_btn.state(["!disabled"])
        self._show(
            rep.score, rep.verdict, rep.findings, rep.url_reports,
            rep.subscores, rep.headers, rep.auth, rep.attachments, rep.confidence, rep.email_ml_probability,
        )
        self.status.set(f"Analysis complete (Email mode). Verdict: {rep.verdict} ({rep.score}/100)")

    def _show(self, score, verdict, findings, url_reports, subscores, headers, auth, attachments, confidence="", email_ml=None):
        conf_str = f"  ({confidence} confidence)" if confidence else ""
        self.verdict_lbl.config(text=f"{verdict}{conf_str}", foreground=COLORS[verdict])
        self.score_lbl.config(text=f"Risk score: {score}/100")
        self.bar["value"] = score

        if subscores:
            parts = [f"{k.title()}: {v}" for k, v in subscores.items()]
            if email_ml is not None:
                parts.append(f"Email ML: {email_ml:.0%}")
            self.subscore_lbl.config(text=" | ".join(parts))
        else:
            self.subscore_lbl.config(text="URL analysis mode")

        self.tree.delete(*self.tree.get_children())
        rows = list(findings)
        for r in url_reports:
            if len(url_reports) == 1 and r.findings is findings:
                continue
            for f in r.findings:
                if f.severity != "info" or f.category == "Machine learning":
                    rows.append(analyzer.Finding(
                        f.category, f"[{r.host or r.url[:30]}] {f.message}",
                        f.weight, f.severity, rule_id=f.rule_id, evidence=f.evidence,
                    ))
        rows.sort(key=lambda x: (-analyzer.SEVERITY_ORDER.get(x.severity, 0), -x.weight))
        for f in rows:
            self.tree.insert(
                "", "end",
                values=(f.rule_id or "-", f.severity.upper(), f.category, f.message, f.evidence[:40], f.weight),
                tags=(SEV_TAG.get(f.severity, "info"),),
            )
        if not rows:
            self.tree.insert("", "end", values=("-", "INFO", "-", "No phishing indicators detected", "", 0), tags=("info",))

        self.url_tree.delete(*self.url_tree.get_children())
        for r in sorted(url_reports, key=lambda x: -x.score):
            top = max(r.findings, key=lambda x: x.weight, default=None)
            ml = f"{r.ml_probability:.0%}" if r.ml_probability is not None else "-"
            sev = top.severity if top and top.weight else "info"
            self.url_tree.insert(
                "", "end",
                values=(r.score, ml, r.registered_domain or r.host, r.url, top.message if top and top.weight else "None"),
                tags=(SEV_TAG.get(sev, "info"),),
            )

        # Headers & Auth tab
        self.hdr_text.config(state="normal")
        self.hdr_text.delete("1.0", "end")
        if auth:
            self.hdr_text.insert("end", "=== Authentication Summary ===\n")
            self.hdr_text.insert("end", f"SPF        : {auth.spf}\n")
            self.hdr_text.insert("end", f"DKIM       : {auth.dkim}\n")
            self.hdr_text.insert("end", f"DMARC      : {auth.dmarc}\n")
            self.hdr_text.insert("end", f"Aligned    : {auth.aligned}\n")
            self.hdr_text.insert("end", f"From       : @{auth.from_domain or '-'}\n")
            self.hdr_text.insert("end", f"Reply-To   : @{auth.reply_to_domain or '-'}\n")
            self.hdr_text.insert("end", f"Return-Path: @{auth.return_path_domain or '-'}\n\n")
        if headers:
            self.hdr_text.insert("end", "=== Parsed Headers ===\n")
            for k, v in headers.items():
                self.hdr_text.insert("end", f"{k}: {v}\n")
        self.hdr_text.config(state="disabled")

        # Attachments tab
        self.att_tree.delete(*self.att_tree.get_children())
        for a in attachments:
            sev = "critical" if a.risk_score >= 30 else ("high" if a.risk_score >= 20 else ("medium" if a.risk_score > 0 else "info"))
            notes = "; ".join(a.risk_notes) if a.risk_notes else "No issues detected"
            self.att_tree.insert("", "end", values=(a.filename, a.content_type, a.size, a.risk_score, notes, a.sha256[:16] + "..."), tags=(sev,))

    def batch_scan(self):
        folder = filedialog.askdirectory(title="Select folder containing .eml files")
        if not folder:
            return
        files = sorted(Path(folder).glob("*.eml"))
        if not files:
            messagebox.showinfo("Batch Scan", "No .eml files found in the selected folder.")
            return
        u_model = self.url_model if self.use_ml.get() else None
        e_model = self.email_model if self.use_ml.get() else None
        summary = []
        for p in files:
            rep = analyzer.analyze_eml_file(str(p), blacklist=self.blacklist, ml_model=u_model, email_ml_model=e_model, allowlist=self.allowlist)
            summary.append(f"[{rep.verdict:11s}] {rep.score:3d}/100  {p.name}")
        messagebox.showinfo(f"Batch Scan ({len(files)} files)", "\n".join(summary[:30]))

    def export_json(self):
        if self.last_report is None:
            messagebox.showinfo("Export", "Run an analysis first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON files", "*.json")])
        if not path:
            return
        Path(path).write_text(json.dumps(self.last_report.to_dict(), indent=2), encoding="utf-8")
        self.status.set(f"Report exported to {path}")

    def _on_url_dblclick(self, _event):
        sel = self.url_tree.selection()
        if not sel:
            return
        url = self.url_tree.item(sel[0], "values")[3]
        host = analyzer.get_host(url)
        if host and messagebox.askyesno("Blacklist", f"Add '{host}' to the blacklist?"):
            analyzer.add_to_blacklist(host)
            self.blacklist = analyzer.load_blacklist()
            self.status.set(f"Added {host} to blacklist ({len(self.blacklist)} entries).")


if __name__ == "__main__":
    PhishingApp().mainloop()

"""
cli.py - Command-line interface for the Phishing Email & URL Detection System.

Examples:
  python cli.py --url "http://paypa1-support.xyz/login"
  python cli.py --eml suspicious.eml --json
  python cli.py --dir ./inbox_dump --out report.json
  python cli.py --url "https://bit.ly/3xyz" --online
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

import analyzer
import ml_model


def _exit_code_for(verdicts: List[str]) -> int:
    if any(v == "PHISHING" for v in verdicts):
        return 2
    if any(v == "SUSPICIOUS" for v in verdicts):
        return 1
    return 0


def _print_url_report(rep: analyzer.UrlReport) -> None:
    print(f"Target   : {rep.url}")
    print(f"Host     : {rep.host or '-'} (registered: {rep.registered_domain or '-'})")
    print(f"Verdict  : {rep.verdict} (Score: {rep.score}/100)")
    if rep.ml_probability is not None:
        reasons = f" [{', '.join(rep.ml_reasons)}]" if rep.ml_reasons else ""
        print(f"ML Prob  : {rep.ml_probability:.1%}{reasons}")
    print("Findings :")
    if not rep.findings:
        print("  - None")
    for f in sorted(rep.findings, key=lambda x: (-analyzer.SEVERITY_ORDER.get(x.severity, 0), -x.weight)):
        rid = f"[{f.rule_id}] " if f.rule_id else ""
        print(f"  - [{f.severity.upper()}] {rid}{f.category}: {f.message} (+{f.weight})")


def _print_email_report(rep: analyzer.EmailReport, label: str = "Email") -> None:
    print(f"Target     : {label}")
    print(f"Verdict    : {rep.verdict} (Score: {rep.score}/100, Confidence: {rep.confidence})")
    if rep.subscores:
        subs = ", ".join(f"{k}={v}" for k, v in rep.subscores.items())
        print(f"Subscores  : {subs}")
    if rep.auth:
        print(f"Auth       : SPF={rep.auth.spf} DKIM={rep.auth.dkim} DMARC={rep.auth.dmarc} Aligned={rep.auth.aligned}")
    if rep.email_ml_probability is not None:
        print(f"Email ML   : {rep.email_ml_probability:.1%}")
    print("Findings   :")
    if not rep.findings:
        print("  - None")
    for f in sorted(rep.findings, key=lambda x: (-analyzer.SEVERITY_ORDER.get(x.severity, 0), -x.weight)):
        rid = f"[{f.rule_id}] " if f.rule_id else ""
        print(f"  - [{f.severity.upper()}] {rid}{f.category}: {f.message} (+{f.weight})")
    if rep.attachments:
        print(f"Attachments ({len(rep.attachments)}):")
        for a in rep.attachments:
            notes = "; ".join(a.risk_notes) if a.risk_notes else "Clean"
            print(f"  - {a.filename} ({a.size} B, {a.content_type}): {notes}")
    if rep.url_reports:
        print(f"URLs ({len(rep.url_reports)}):")
        for u in sorted(rep.url_reports, key=lambda x: -x.score):
            print(f"  - [{u.score}/100] {u.url}")


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Industry-standard Phishing Email & URL Detector CLI")
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--url", help="Analyze a single URL")
    grp.add_argument("--eml", help="Analyze a single .eml file")
    grp.add_argument("--dir", help="Batch-analyze all .eml files in a directory")
    grp.add_argument("--text", help="Analyze raw email text (or '-' for stdin)")
    ap.add_argument("--online", action="store_true", help="Enable SSRF-guarded DNS/TLS/RDAP/redirect checks")
    ap.add_argument("--no-ml", action="store_true", help="Disable ML classifiers (rules only)")
    ap.add_argument("--json", action="store_true", help="Print JSON output to stdout")
    ap.add_argument("--out", help="Write JSON report to file")
    args = ap.parse_args(argv)

    blacklist = analyzer.load_blacklist()
    allowlist = analyzer.load_allowlist()
    url_clf = None if args.no_ml else ml_model.load_or_train()
    email_clf = None if args.no_ml else ml_model.load_or_train_email()

    results: List[Dict[str, Any]] = []
    verdicts: List[str] = []

    if args.url:
        rep = analyzer.analyze_url(args.url, blacklist=blacklist, ml_model=url_clf, allowlist=allowlist, online=args.online)
        verdicts.append(rep.verdict)
        results.append(rep.to_dict())
        if not args.json:
            _print_url_report(rep)
    elif args.eml:
        rep = analyzer.analyze_eml_file(args.eml, blacklist=blacklist, ml_model=url_clf, email_ml_model=email_clf, allowlist=allowlist, online=args.online)
        verdicts.append(rep.verdict)
        d = rep.to_dict()
        d["file"] = args.eml
        results.append(d)
        if not args.json:
            _print_email_report(rep, args.eml)
    elif args.dir:
        eml_files = sorted(Path(args.dir).glob("*.eml"))
        for p in eml_files:
            rep = analyzer.analyze_eml_file(str(p), blacklist=blacklist, ml_model=url_clf, email_ml_model=email_clf, allowlist=allowlist, online=args.online)
            verdicts.append(rep.verdict)
            d = rep.to_dict()
            d["file"] = str(p)
            results.append(d)
            if not args.json:
                print(f"[{rep.verdict:11s}] {rep.score:3d}/100  {p.name}")
    elif args.text:
        content = sys.stdin.read() if args.text == "-" else args.text
        rep = analyzer.analyze_email(content, blacklist=blacklist, ml_model=url_clf, email_ml_model=email_clf, allowlist=allowlist, online=args.online)
        verdicts.append(rep.verdict)
        results.append(rep.to_dict())
        if not args.json:
            _print_email_report(rep, "stdin/text")

    payload = results[0] if len(results) == 1 else {"count": len(results), "results": results}
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        if not args.json:
            print(f"\nReport written to {args.out}")
    if args.json:
        print(json.dumps(payload, indent=2))

    return _exit_code_for(verdicts)


if __name__ == "__main__":
    sys.exit(main())

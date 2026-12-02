# Phishing Email & URL Detection System (v2.0)

An industry-standard desktop, CLI, and Python-library phishing detection system combining deterministic threat-intelligence heuristics, RFC 5322 email & MIME attachment inspection, deep HTML analysis, optional SSRF-guarded online enrichment, and hybrid ML classifiers (URL + Email NLP).

## Quick Start

```bash
pip install -r requirements.txt
python app.py
```

On first launch, if pre-trained models (`url_model.joblib`, `email_model.joblib`) are not present, the app trains baseline models automatically.

## CLI Usage

```bash
# Analyze a single URL
python cli.py --url "http://paypa1-support.xyz/login"

# Analyze an .eml file with JSON output
python cli.py --eml suspicious.eml --json

# Batch-scan a folder of .eml files and export JSON
python cli.py --dir ./emails --out report.json

# Enable SSRF-guarded online checks (DNS, TLS cert, RDAP domain age, redirect unshortening)
python cli.py --url "https://bit.ly/example" --online
```

Exit codes: `0` = Likely Safe, `1` = Suspicious, `2` = Phishing.

## Project Layout

| File | Purpose |
|---|---|
| `threat_intel.py` | Multi-level PSL domain parsing, allowlist/blacklist, IDN homograph & Damerau-Levenshtein typosquatting detection, SSRF-guarded DNS/TLS/RDAP/redirect enrichment |
| `analyzer.py` | Core URL, RFC 5322 header/auth (SPF/DKIM/DMARC + alignment), HTML (link mismatch, forms, meta-refresh, hidden CSS), MIME attachment (double extensions, HTML smuggling, SHA-256), and scoring engine |
| `ml_model.py` | Hybrid URL classifier (27 lexical features + char n-gram TF-IDF + LR/RF soft-voting ensemble) and Email NLP classifier (word + char TF-IDF + LR) with domain-grouped evaluation |
| `train_model.py` | CLI to train URL and Email classifiers on real-world CSV datasets (`--url-csv`, `--email-csv`) |
| `cli.py` | Command-line interface for single, batch, and CI/CD JSON scanning |
| `app.py` | Non-blocking Tkinter desktop GUI with subscores, Indicators, URLs, Headers & Auth, Attachments tabs, batch scan, and JSON export |
| `tests/test_phishing_detector.py` | Automated unit & integration test suite |
| `blacklist.txt` / `allowlist.txt` | User-managed domain lists |

## Training on Real-World Data

The built-in synthetic data is only a baseline demo. For production accuracy, train on real feeds (e.g., PhishTank/OpenPhish + Tranco for URLs; SpamAssassin/Enron/phishing corpora for emails):

```bash
python train_model.py --url-csv urls.csv --email-csv emails.csv
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

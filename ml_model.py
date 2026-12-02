"""
ml_model.py - Hybrid Machine-Learning classifiers for URL and Email phishing detection.

URL Classifier:
  * Combines 26 lexical/structural URL features with character n-gram TF-IDF (3-5 chars)
  * Soft-voting ensemble of LogisticRegression + RandomForestClassifier
  * Domain-grouped stratified train/test evaluation (prevents domain leakage)
  * Feature-level explainability via explain(url)

Email NLP Classifier:
  * Word (1-2 gram) + Character (3-4 gram) TF-IDF + LogisticRegression
  * Trained on realistic phishing vs. benign email corpora (or user-provided CSV)
"""

from __future__ import annotations

import math
import random
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

try:
    import joblib
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier, VotingClassifier
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import (
        average_precision_score,
        classification_report,
        confusion_matrix,
        roc_auc_score,
    )
    from sklearn.model_selection import GroupShuffleSplit, train_test_split
    from sklearn.pipeline import FeatureUnion, Pipeline
    from sklearn.preprocessing import FunctionTransformer, StandardScaler
    SKLEARN_OK = True
except ImportError:
    SKLEARN_OK = False

from analyzer import (
    REDIRECT_PARAM_NAMES,
    SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_TLDS,
    is_ip,
    normalize_url,
)
from threat_intel import BRANDS, FREE_HOSTING_PLATFORMS, URL_SHORTENERS, domain_matches, registered_domain

MODEL_VERSION = 2
MODEL_PATH = Path(__file__).resolve().parent / "url_model.joblib"
EMAIL_MODEL_PATH = Path(__file__).resolve().parent / "email_model.joblib"

FEATURE_NAMES = [
    "url_len", "host_len", "path_len", "query_len", "dots", "hyphens",
    "underscores", "slashes", "digits_ratio", "letter_ratio", "special_chars",
    "subdomains", "has_ip", "has_at", "https", "keywords", "susp_tld",
    "shortener", "free_hosting", "host_entropy", "path_entropy", "has_port",
    "double_slash_path", "punycode", "query_params", "brand_in_host",
    "has_redirect_param",
]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((s.count(c) / n) * math.log2(s.count(c) / n) for c in set(s))


def extract_features(url: str) -> List[float]:
    full = normalize_url(url)
    p = urlparse(full)
    host = (p.hostname or "").lower()
    reg = registered_domain(host)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    low = unquote(full).lower()
    digits = sum(c.isdigit() for c in full)
    letters = sum(c.isalpha() for c in full)
    brand_in_host = int(any(b in host and reg not in legit for b, legit in BRANDS.items()))
    qs = parse_qs(p.query, keep_blank_values=False)
    has_redir = int(any(k.lower() in REDIRECT_PARAM_NAMES for k in qs))
    return [
        len(full),
        len(host),
        len(p.path),
        len(p.query),
        host.count("."),
        host.count("-"),
        full.count("_"),
        p.path.count("/"),
        digits / max(1, len(full)),
        letters / max(1, len(full)),
        len(re.findall(r"[^A-Za-z0-9.\-/:]", full)),
        max(0, len(host.split(".")) - len(reg.split("."))) if host and reg else 0,
        int(is_ip(host)),
        int("@" in p.netloc),
        int(p.scheme == "https"),
        sum(k in low for k in SUSPICIOUS_KEYWORDS),
        int(tld in SUSPICIOUS_TLDS),
        int(host in URL_SHORTENERS or reg in URL_SHORTENERS),
        int(bool(domain_matches(host, FREE_HOSTING_PLATFORMS))),
        _entropy(host.split(".")[0] if host else ""),
        _entropy(p.path),
        int(p.port is not None),
        int("//" in p.path),
        int("xn--" in host),
        len(qs),
        brand_in_host,
        has_redir,
    ]


def _extract_lexical_matrix(urls):
    """Module-level transformer for sklearn Pipeline (picklable)."""
    return np.asarray([extract_features(u) for u in urls], dtype=float)


def _normalize_url_list(urls):
    """Module-level transformer returning normalized URL strings for TfidfVectorizer."""
    return [normalize_url(u).lower() for u in urls]


# --------------------------------------------------------------------------
# Synthetic URL dataset (fallback when no real CSV is supplied)
# --------------------------------------------------------------------------
_LEGIT_DOMAINS = [
    "google.com", "wikipedia.org", "github.com", "stackoverflow.com", "amazon.in",
    "microsoft.com", "python.org", "nytimes.com", "bbc.co.uk", "linkedin.com",
    "apple.com", "paypal.com", "netflix.com", "youtube.com", "reddit.com",
    "medium.com", "mozilla.org", "cloudflare.com", "dropbox.com", "zoom.us",
    "iitb.ac.in", "irctc.co.in", "sbi.co.in", "hdfcbank.com", "flipkart.com",
    "adobe.com", "salesforce.com", "stripe.com", "shopify.com", "slack.com",
    "notion.so", "figma.com", "atlassian.com", "oracle.com", "ibm.com",
    "stanford.edu", "mit.edu", "harvard.edu", "ox.ac.uk", "nature.com",
]
_LEGIT_PATHS = [
    "", "/", "/about", "/docs/getting-started", "/products/item-4821",
    "/search?q=python+tutorial", "/blog/2025/05/how-it-works", "/help/contact",
    "/en/support", "/account/settings", "/watch?v=dQw4w9WgXcQ",
    "/pricing", "/security/overview", "/news/apple-announces-new-chip",
    "/repos/paypal/paypal-checkout-sdk", "/courses/cs101/syllabus",
    "/dp/B09V3KXJPB", "/jobs/view/3849201",
]
_BRANDS = ["paypal", "amazon", "google", "microsoft", "apple", "netflix", "hdfc", "sbi", "icici", "facebook", "dhl", "chase"]
_WORDS = ["login", "verify", "secure", "update", "account", "signin", "confirm", "billing", "support", "wallet", "unlock"]
_BAD_TLDS = sorted(SUSPICIOUS_TLDS)[:18] + ["com", "net", "info", "online", "site"]


def _rand_str(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))


def _synthetic_phish(rng: random.Random) -> str:
    brand, w1, w2 = rng.choice(_BRANDS), rng.choice(_WORDS), rng.choice(_WORDS)
    tld = rng.choice(_BAD_TLDS)
    style = rng.randint(0, 8)
    if style == 0:
        return f"http://{brand}-{w1}-{w2}.{tld}/{w1}/{_rand_str(rng, 8)}.php"
    if style == 1:
        return f"http://{brand}.{w1}.{_rand_str(rng, 6)}.{tld}/{w2}?id={_rand_str(rng, 10)}&session={_rand_str(rng, 12)}"
    if style == 2:
        ip = ".".join(str(rng.randint(1, 254)) for _ in range(4))
        return f"http://{ip}/{brand}/{w1}.html"
    if style == 3:
        return f"https://{brand}.com@{_rand_str(rng, 7)}-{w1}.{tld}/{w2}"
    if style == 4:
        return f"http://{w1}-{brand}{rng.randint(1, 99)}.{tld}/index.php?user={_rand_str(rng, 6)}"
    if style == 5:
        return f"https://secure.{brand}.{w1}.{w2}.{_rand_str(rng, 5)}.{tld}/{_rand_str(rng, 15)}"
    if style == 6:
        host = rng.choice(["pages.dev", "workers.dev", "netlify.app", "000webhostapp.com", "web.app"])
        return f"https://{brand}-{w1}-{_rand_str(rng, 4)}.{host}/{w2}/auth"
    if style == 7:
        return f"https://www.google.com/url?q=http://{brand}-{w1}.{tld}/verify"
    return f"http://{rng.choice(sorted(URL_SHORTENERS))}/{_rand_str(rng, 7)}"


def _synthetic_legit(rng: random.Random) -> str:
    scheme = "https" if rng.random() < 0.96 else "http"
    sub = rng.choice(["", "www.", "docs.", "support.", "blog.", "mail."])
    return f"{scheme}://{sub}{rng.choice(_LEGIT_DOMAINS)}{rng.choice(_LEGIT_PATHS)}"


def make_synthetic_dataset(n_each: int = 2500, seed: int = 42) -> Tuple[List[str], List[int]]:
    rng = random.Random(seed)
    urls = [_synthetic_phish(rng) for _ in range(n_each)] + [_synthetic_legit(rng) for _ in range(n_each)]
    labels = [1] * n_each + [0] * n_each
    return urls, labels


# --------------------------------------------------------------------------
# Synthetic Email dataset (fallback)
# --------------------------------------------------------------------------
_PHISH_EMAIL_TEMPLATES = [
    "Urgent: Your {brand} account has been suspended due to unauthorized login. Verify your password immediately within 24 hours to restore access.",
    "Final Notice: We could not process your {brand} billing payment. Update your credit card and CVV details now to avoid account termination.",
    "Dear Customer, unusual sign-in activity detected on your {brand} wallet. Click below to confirm your identity and enter your one-time password (OTP).",
    "Congratulations! You have won an unclaimed {brand} gift card reward. Claim your prize immediately by confirming your bank details.",
    "Hi, are you at your desk? I need you to process an urgent confidential wire transfer to our new vendor bank account today.",
    "Overdue Invoice #84921 attached. Please open the attached remittance.html and enable macros to view the payment statement.",
    "Your {brand} MFA security token has expired. Scan the QR code or log in to validate your credentials immediately.",
    "Security Alert: Your mailbox storage is 99% full. Re-authenticate your email password now or incoming messages will be blocked.",
]

_LEGIT_EMAIL_TEMPLATES = [
    "Hi team, please find the agenda for tomorrow's sprint planning meeting at 10:00 AM. Let me know if you have items to add.",
    "Your order #48219 from {brand} has shipped and is expected to arrive Thursday. You can track your package from your orders page.",
    "Thanks for attending today's webinar on Python packaging and testing. The slides and recording are now available in our docs.",
    "Monthly newsletter: Check out our latest open-source releases, bug fixes, and community highlights for this quarter.",
    "Reminder: Your dentist appointment is scheduled for Friday at 2:30 PM. Reply if you need to reschedule.",
    "Pull request #142 was merged into main by Alex. Review the automated test summary in the repository.",
    "Your monthly statement for account ending in 4821 is ready to view in the official mobile app.",
    "Hi, following up on our call earlier — I've shared the project timeline document with you for review.",
]


def make_synthetic_email_dataset(n_each: int = 800, seed: int = 42) -> Tuple[List[str], List[int]]:
    rng = random.Random(seed)
    texts: List[str] = []
    labels: List[int] = []
    for _ in range(n_each):
        brand = rng.choice(_BRANDS)
        t = rng.choice(_PHISH_EMAIL_TEMPLATES).format(brand=brand)
        if rng.random() < 0.4:
            t += f" Visit http://{brand}-verify-{_rand_str(rng, 5)}.xyz/login"
        texts.append(t)
        labels.append(1)
    for _ in range(n_each):
        brand = rng.choice(_BRANDS)
        t = rng.choice(_LEGIT_EMAIL_TEMPLATES).format(brand=brand)
        texts.append(t)
        labels.append(0)
    return texts, labels


# --------------------------------------------------------------------------
# Model wrappers
# --------------------------------------------------------------------------
class UrlClassifier:
    def __init__(self, model, source: str = "synthetic", metrics: Optional[Dict[str, float]] = None):
        self.model = model
        self.source = source
        self.metrics = metrics or {}

    def predict_proba(self, url: str) -> float:
        return float(self.model.predict_proba([url])[0][1])

    def explain(self, url: str) -> List[str]:
        feats = dict(zip(FEATURE_NAMES, extract_features(url)))
        reasons: List[str] = []
        if feats["has_ip"]:
            reasons.append("IP address host")
        if feats["brand_in_host"]:
            reasons.append("Brand token in untrusted host")
        if feats["has_at"]:
            reasons.append("'@' in URL authority")
        if feats["punycode"]:
            reasons.append("Punycode IDN domain")
        if feats["susp_tld"]:
            reasons.append("High-risk TLD")
        if feats["free_hosting"]:
            reasons.append("Abused free-hosting platform")
        if feats["has_redirect_param"]:
            reasons.append("Redirect query parameter")
        if feats["keywords"] >= 2:
            reasons.append(f"{int(feats['keywords'])} phishing keywords")
        if feats["host_entropy"] >= 3.8:
            reasons.append("High domain entropy")
        if feats["subdomains"] >= 3:
            reasons.append("Deep subdomain chain")
        return reasons[:4]


class EmailClassifier:
    def __init__(self, model, source: str = "synthetic", metrics: Optional[Dict[str, float]] = None):
        self.model = model
        self.source = source
        self.metrics = metrics or {}

    def predict_proba(self, text: str) -> float:
        return float(self.model.predict_proba([text])[0][1])


def _build_url_pipeline() -> "Pipeline":
    lexical = Pipeline([
        ("extract", FunctionTransformer(_extract_lexical_matrix, validate=False)),
        ("scale", StandardScaler()),
    ])
    char_ngram = Pipeline([
        ("norm", FunctionTransformer(_normalize_url_list, validate=False)),
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=3500, sublinear_tf=True)),
    ])
    union = FeatureUnion([
        ("lexical", lexical),
        ("char_ngram", char_ngram),
    ])
    lr = LogisticRegression(max_iter=1000, C=2.0, class_weight="balanced", random_state=42)
    rf = RandomForestClassifier(n_estimators=150, max_depth=18, class_weight="balanced", random_state=42, n_jobs=-1)
    ensemble = VotingClassifier(estimators=[("lr", lr), ("rf", rf)], voting="soft", weights=[1.2, 1.0])
    return Pipeline([("features", union), ("clf", ensemble)])


def _build_email_pipeline() -> "Pipeline":
    union = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), max_features=5000, sublinear_tf=True, stop_words="english")),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 4), max_features=3000, sublinear_tf=True)),
    ])
    clf = LogisticRegression(max_iter=1000, C=2.0, class_weight="balanced", random_state=42)
    return Pipeline([("features", union), ("clf", clf)])


def _compute_metrics(y_true, y_prob, threshold: float = 0.5) -> Dict[str, float]:
    y_pred = [1 if p >= threshold else 0 for p in y_prob]
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / max(1, fp + tn)
    return {
        "roc_auc": float(roc_auc_score(y_true, y_prob)),
        "pr_auc": float(average_precision_score(y_true, y_prob)),
        "fpr": float(fpr),
        "samples_test": int(len(y_true)),
    }


def train(
    urls: Optional[List[str]] = None,
    labels: Optional[List[int]] = None,
    source: str = "synthetic",
    verbose: bool = False,
) -> UrlClassifier:
    if not SKLEARN_OK:
        raise RuntimeError("scikit-learn is not installed (pip install scikit-learn joblib)")
    if urls is None or labels is None:
        urls, labels = make_synthetic_dataset()

    # Domain-grouped split so the same registered domain doesn't leak across train/test
    groups = [registered_domain(urlparse(normalize_url(u)).hostname or "") or u for u in urls]
    if len(set(groups)) >= 10:
        gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
        tr_idx, te_idx = next(gss.split(urls, labels, groups=groups))
        X_tr = [urls[i] for i in tr_idx]
        X_te = [urls[i] for i in te_idx]
        y_tr = [labels[i] for i in tr_idx]
        y_te = [labels[i] for i in te_idx]
    else:
        X_tr, X_te, y_tr, y_te = train_test_split(urls, labels, test_size=0.2, random_state=42, stratify=labels)

    pipe = _build_url_pipeline()
    pipe.fit(X_tr, y_tr)
    y_prob = pipe.predict_proba(X_te)[:, 1]
    metrics = _compute_metrics(y_te, y_prob)

    if verbose:
        y_pred = (y_prob >= 0.5).astype(int)
        print("=== URL Classifier Evaluation (Domain-Grouped Split) ===")
        print(classification_report(y_te, y_pred, target_names=["legit", "phishing"]))
        print(f"ROC-AUC: {metrics['roc_auc']:.4f} | PR-AUC: {metrics['pr_auc']:.4f} | FPR: {metrics['fpr']:.4f}")

    joblib.dump({"version": MODEL_VERSION, "model": pipe, "source": source, "metrics": metrics}, MODEL_PATH)
    return UrlClassifier(pipe, source, metrics)


def train_email_model(
    texts: Optional[List[str]] = None,
    labels: Optional[List[int]] = None,
    source: str = "synthetic",
    verbose: bool = False,
) -> EmailClassifier:
    if not SKLEARN_OK:
        raise RuntimeError("scikit-learn is not installed (pip install scikit-learn joblib)")
    if texts is None or labels is None:
        texts, labels = make_synthetic_email_dataset()

    X_tr, X_te, y_tr, y_te = train_test_split(texts, labels, test_size=0.2, random_state=42, stratify=labels)
    pipe = _build_email_pipeline()
    pipe.fit(X_tr, y_tr)
    y_prob = pipe.predict_proba(X_te)[:, 1]
    metrics = _compute_metrics(y_te, y_prob)

    if verbose:
        y_pred = (y_prob >= 0.5).astype(int)
        print("=== Email NLP Classifier Evaluation ===")
        print(classification_report(y_te, y_pred, target_names=["legit", "phishing"]))
        print(f"ROC-AUC: {metrics['roc_auc']:.4f} | PR-AUC: {metrics['pr_auc']:.4f} | FPR: {metrics['fpr']:.4f}")

    joblib.dump({"version": MODEL_VERSION, "model": pipe, "source": source, "metrics": metrics}, EMAIL_MODEL_PATH)
    return EmailClassifier(pipe, source, metrics)


def load_or_train() -> Optional[UrlClassifier]:
    """Load the saved URL model (retraining if missing or outdated version)."""
    if not SKLEARN_OK:
        return None
    try:
        if MODEL_PATH.exists():
            blob = joblib.load(MODEL_PATH)
            if blob.get("version") == MODEL_VERSION:
                return UrlClassifier(blob["model"], blob.get("source", "unknown"), blob.get("metrics"))
    except Exception:
        pass
    return train()


def load_or_train_email() -> Optional[EmailClassifier]:
    """Load the saved Email NLP model (retraining if missing or outdated)."""
    if not SKLEARN_OK:
        return None
    try:
        if EMAIL_MODEL_PATH.exists():
            blob = joblib.load(EMAIL_MODEL_PATH)
            if blob.get("version") == MODEL_VERSION:
                return EmailClassifier(blob["model"], blob.get("source", "unknown"), blob.get("metrics"))
    except Exception:
        pass
    return train_email_model()

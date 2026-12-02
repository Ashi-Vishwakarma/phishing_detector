"""
analyzer.py - Industry-grade rule-based & structural phishing analysis engine
for URLs, raw emails, and .eml MIME messages.

Capabilities:
  * Defanged URL normalization & multi-format IP detection (IPv4/IPv6/hex/octal/DWORD)
  * Public-suffix-aware domain parsing, allowlist/blacklist matching
  * IDN/punycode homograph & Damerau-Levenshtein / leetspeak typosquatting detection
  * Open-redirect, abused cloud-hosting, dangerous file extension, & data/js URI checks
  * RFC 5322 folded-header parsing, SPF/DKIM/DMARC + alignment checks, Return-Path/Reply-To
  * Deep HTML inspection: link-text mismatch, external <form>, meta-refresh, iframe/script, hidden text
  * Zero-width Unicode & HTML-entity deobfuscation
  * Full .eml MIME attachment inspection (dangerous extensions, double extensions, HTML smuggling, SHA-256)
  * Optional SSRF-guarded online enrichment (DNS, TLS cert, RDAP age, redirect unshortening)
  * Dual ML integration (URL classifier + Email text classifier)
"""

from __future__ import annotations

import hashlib
import html
import ipaddress
import math
import re
from dataclasses import asdict, dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, unquote, urlparse

from threat_intel import (
    ALLOWLIST_FILE,
    BLACKLIST_FILE,
    BRANDS,
    FREE_HOSTING_PLATFORMS,
    URL_SHORTENERS,
    ZERO_WIDTH_CHARS,
    OnlineEnrichment,
    add_domain_to_list,
    detect_homograph,
    detect_typosquatting,
    domain_matches,
    enrich_url_online,
    load_domain_list,
    registered_domain,
)

BASE_DIR = Path(__file__).resolve().parent

# --------------------------------------------------------------------------
# Constants / patterns
# --------------------------------------------------------------------------
URL_RE = re.compile(r"""(?i)\b((?:https?://|hxxps?://|www\.)[^\s<>"'\)\]]+)""")
BARE_DOMAIN_RE = re.compile(
    r"(?i)^(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:[/?#]\S*)?$"
)

SUSPICIOUS_TLDS: Set[str] = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "work",
    "zip", "mov", "country", "kim", "loan", "men", "support", "icu", "buzz",
    "rest", "fit", "cam", "cfd", "sbs", "monster", "quest", "shop", "live",
    "vip", "win", "bid", "stream", "download", "racing", "party", "gdn",
}

SUSPICIOUS_KEYWORDS: List[str] = [
    "login", "signin", "sign-in", "verify", "update", "secure", "account",
    "banking", "confirm", "password", "wallet", "suspend", "unlock",
    "billing", "invoice", "authenticate", "recover", "webscr", "credential",
    "passcode", "mfa", "2fa", "otp", "validate", "reactivate", "support",
]

DANGEROUS_URL_EXTENSIONS: Set[str] = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".hta", ".iso", ".img", ".lnk", ".apk", ".msi", ".dll", ".jar", ".wsf",
}

DANGEROUS_ATTACHMENT_EXTS: Set[str] = DANGEROUS_URL_EXTENSIONS | {
    ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".html", ".htm", ".svg",
    ".chm", ".reg",
}

ARCHIVE_EXTS: Set[str] = {".zip", ".rar", ".7z", ".tar", ".gz", ".cab"}

REDIRECT_PARAM_NAMES: Set[str] = {
    "url", "redirect", "redirect_uri", "redirect_url", "next", "goto",
    "dest", "destination", "target", "return", "return_url", "returnto",
    "continue", "u", "q", "link", "out", "redir",
}

# Phrase groups for email body analysis: (rule_id, category, weight, patterns)
TEXT_RULES: List[Tuple[str, str, int, List[str]]] = [
    ("TXT-001", "Urgency / pressure", 12, [
        r"\burgent(ly)?\b", r"\bimmediate(ly)?\b", r"\bact now\b",
        r"within \d+ (hours?|days?|minutes?)", r"\bfinal (notice|warning|reminder)\b",
        r"\blast chance\b", r"\bexpires? (today|soon|in \d+)\b", r"\bas soon as possible\b",
        r"\baction required\b", r"\brespond immediately\b",
    ]),
    ("TXT-002", "Credential / data request", 18, [
        r"verify your (account|identity|password|information|email|login)",
        r"confirm your (account|identity|password|details|information|billing)",
        r"update your (payment|billing|account|password|card|details)",
        r"\b(enter|provide|send|submit|reset) your (password|pin|otp|card|ssn|credentials|passcode)\b",
        r"\blog ?in to (verify|confirm|restore|secure|unlock|view)\b",
        r"\b(cvv|otp|one[- ]time password|2fa code|security code)\b",
        r"\bclick (here|below) to (verify|login|sign in|unlock|confirm)\b",
    ]),
    ("TXT-003", "Threat / account suspension", 15, [
        r"account (has been |will be |is |was )?(temporarily )?(suspended|locked|disabled|closed|limited|restricted|compromised)",
        r"unauthori[sz]ed (access|activity|login|sign[- ]?in|transaction|attempt)",
        r"suspicious (activity|login|sign[- ]?in|attempt)",
        r"\blegal action\b", r"\bpermanently (deleted|closed|blocked|terminated)\b",
        r"\bfailure to (verify|comply|respond)\b",
    ]),
    ("TXT-004", "Prize / financial lure", 14, [
        r"\byou(['’]ve| have) won\b", r"\blottery\b", r"\bclaim your (prize|reward|gift|refund|bonus)\b",
        r"\bcongratulations\b", r"\bunclaimed (funds|money|reward|inheritance)\b",
        r"\bgift card\b", r"\bcrypto(currency)? (giveaway|reward|airdrop|wallet)\b",
        r"\btax refund\b",
    ]),
    ("TXT-005", "BEC / payment diversion", 16, [
        r"\bwire transfer\b", r"\bchanged? (our |my )?bank (account|details)\b",
        r"\boverdue invoice\b", r"\bremittance\b", r"\bpayment (is )?overdue\b",
        r"\bconfidential (request|task|favor)\b", r"\bare you (available|at your desk)\b",
        r"\bpurchase gift cards?\b",
    ]),
    ("TXT-006", "Generic greeting", 6, [
        r"\bdear (customer|user|client|member|account holder|sir/madam|valued (customer|member|user))\b",
    ]),
    ("TXT-007", "Attachment / QR lure", 10, [
        r"\bopen the attached\b", r"\bsee attached (invoice|document|file|remittance)\b",
        r"\benable (macros|content|editing)\b",
        r"\b(invoice|payment|statement|document|remittance)\.(zip|html?|exe|docm?|xlsm?|iso)\b",
        r"\bscan (the |this )?qr ?code\b",
    ]),
]

SEVERITY_ORDER: Dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


# --------------------------------------------------------------------------
# Data classes
# --------------------------------------------------------------------------
@dataclass
class Finding:
    category: str
    message: str
    weight: int
    severity: str = "medium"  # critical | high | medium | low | info
    rule_id: str = ""
    evidence: str = ""


@dataclass
class AttachmentInfo:
    filename: str
    content_type: str
    size: int
    sha256: str = ""
    risk_notes: List[str] = field(default_factory=list)
    risk_score: int = 0


@dataclass
class AuthSummary:
    spf: str = "unknown"
    dkim: str = "unknown"
    dmarc: str = "unknown"
    from_domain: str = ""
    reply_to_domain: str = ""
    return_path_domain: str = ""
    aligned: Optional[bool] = None


@dataclass
class UrlReport:
    url: str
    normalized_url: str = ""
    host: str = ""
    registered_domain: str = ""
    findings: List[Finding] = field(default_factory=list)
    rule_score: int = 0
    ml_probability: Optional[float] = None
    ml_reasons: List[str] = field(default_factory=list)
    online: Optional[OnlineEnrichment] = None

    @property
    def score(self) -> int:
        return min(100, self.rule_score)

    @property
    def verdict(self) -> str:
        return verdict_for(self.score)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "normalized_url": self.normalized_url,
            "host": self.host,
            "registered_domain": self.registered_domain,
            "score": self.score,
            "verdict": self.verdict,
            "ml_probability": self.ml_probability,
            "ml_reasons": self.ml_reasons,
            "findings": [asdict(f) for f in self.findings],
        }


@dataclass
class EmailReport:
    score: int
    verdict: str
    findings: List[Finding]
    url_reports: List[UrlReport]
    headers: Dict[str, str] = field(default_factory=dict)
    attachments: List[AttachmentInfo] = field(default_factory=list)
    auth: Optional[AuthSummary] = None
    email_ml_probability: Optional[float] = None
    confidence: str = "Medium"
    subscores: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "verdict": self.verdict,
            "confidence": self.confidence,
            "subscores": self.subscores,
            "email_ml_probability": self.email_ml_probability,
            "auth": asdict(self.auth) if self.auth else None,
            "headers": self.headers,
            "findings": [asdict(f) for f in self.findings],
            "attachments": [asdict(a) for a in self.attachments],
            "urls": [u.to_dict() for u in self.url_reports],
        }


# --------------------------------------------------------------------------
# Helpers & Normalization
# --------------------------------------------------------------------------
def load_blacklist(path: Path = BLACKLIST_FILE) -> Set[str]:
    return load_domain_list(path)


def add_to_blacklist(domain: str, path: Path = BLACKLIST_FILE) -> None:
    add_domain_to_list(domain, path)


def load_allowlist(path: Path = ALLOWLIST_FILE) -> Set[str]:
    return load_domain_list(path)


def add_to_allowlist(domain: str, path: Path = ALLOWLIST_FILE) -> None:
    add_domain_to_list(domain, path)


def refang_url(url: str) -> str:
    """Convert common analyst-defanged URLs (hxxp, [.], [:]) back to standard form."""
    u = url.strip()
    u = re.sub(r"(?i)^hxxps://", "https://", u)
    u = re.sub(r"(?i)^hxxp://", "http://", u)
    u = u.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    return u


def normalize_url(url: str) -> str:
    url = refang_url(url).rstrip(".,;:!?")
    if not re.match(r"(?i)^[a-z][a-z0-9+.-]*://", url):
        url = "http://" + url
    return url


def get_host(url: str) -> str:
    try:
        return (urlparse(normalize_url(url)).hostname or "").lower().strip("[]")
    except ValueError:
        return ""


def is_ip(host: str) -> bool:
    if not host:
        return False
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass
    # Obfuscated IPv4: decimal DWORD (e.g., 3232235777), octal (0177.0.0.1), hex (0x7f.0.0.1)
    if re.fullmatch(r"\d{8,10}", clean):
        try:
            val = int(clean)
            return 0 <= val <= 0xFFFFFFFF
        except ValueError:
            return False
    if re.fullmatch(r"(0x[0-9a-f]+|0[0-7]+|\d+)(\.(0x[0-9a-f]+|0[0-7]+|\d+)){1,3}", clean, re.I):
        return True
    return False


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((s.count(c) / n) * math.log2(s.count(c) / n) for c in set(s))


def extract_urls(text: str) -> List[str]:
    seen: Set[str] = set()
    urls: List[str] = []
    for m in URL_RE.finditer(text):
        u = m.group(1).rstrip(".,;:!?")
        if u not in seen:
            seen.add(u)
            urls.append(u)
    return urls


def looks_like_url(text: str) -> bool:
    text = refang_url(text.strip())
    if not text or "\n" in text or " " in text:
        return False
    return bool(URL_RE.fullmatch(text) or BARE_DOMAIN_RE.match(text))


# --------------------------------------------------------------------------
# URL analysis
# --------------------------------------------------------------------------
def analyze_url(
    url: str,
    blacklist: Optional[Set[str]] = None,
    ml_model=None,
    allowlist: Optional[Set[str]] = None,
    online: bool = False,
    _depth: int = 0,
) -> UrlReport:
    blacklist = blacklist if blacklist is not None else load_blacklist()
    allowlist = allowlist if allowlist is not None else load_allowlist()

    full = normalize_url(url)
    host = get_host(full)
    reg = registered_domain(host)
    report = UrlReport(url=url, normalized_url=full, host=host, registered_domain=reg)
    f = report.findings

    def add(rule_id: str, cat: str, msg: str, weight: int, sev: str = "medium", evidence: str = ""):
        f.append(Finding(cat, msg, weight, sev, rule_id=rule_id, evidence=evidence))

    try:
        parsed = urlparse(full)
    except ValueError:
        add("URL-000", "URL structure", "Malformed URL syntax", 20, "high", url[:80])
        report.rule_score = 20
        return report

    scheme = parsed.scheme.lower()
    if scheme in ("javascript", "vbscript", "data"):
        add("URL-001", "URL structure", f"Dangerous URI scheme '{scheme}:'", 45, "critical", full[:80])
        report.rule_score = 45
        return report

    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    lowered = unquote(full).lower()
    is_allowlisted = bool(domain_matches(host, allowlist))

    # 1. Blacklist
    bl_hit = domain_matches(host, blacklist)
    if bl_hit:
        add("URL-002", "Blacklist", f"Domain matches blacklist entry '{bl_hit}'", 60, "critical", host)

    # 2. IP host
    if is_ip(host):
        add("URL-003", "URL structure", "Host is an IP address (or obfuscated IP) instead of a domain", 30, "high", host)

    # 3. '@' / '%40' authority spoofing
    if "@" in parsed.netloc or "%40" in parsed.netloc.lower():
        add("URL-004", "URL structure", "URL authority contains '@' (hides real destination host)", 28, "high", parsed.netloc)

    # 4. Homograph / Punycode / Mixed-script Unicode
    is_homo, decoded_host, homo_reason = detect_homograph(host)
    if is_homo:
        add("URL-005", "Homograph", homo_reason, 28, "high", decoded_host)

    # 5. Typosquatting / Leetspeak
    typo = detect_typosquatting(host, allowlist=allowlist)
    if typo:
        brand, reason = typo
        add("URL-006", "Impersonation", reason, 38, "critical", host)

    # 6. Transport security
    if scheme == "http" and not is_allowlisted:
        add("URL-007", "Transport", "Unencrypted HTTP connection (no TLS)", 8, "low", scheme)

    # 7. Structural anomalies
    if len(full) > 120 and not is_allowlisted:
        add("URL-008", "URL structure", f"Very long URL ({len(full)} characters)", 10, "low")
    elif len(full) > 80 and not is_allowlisted:
        add("URL-008", "URL structure", f"Long URL ({len(full)} characters)", 5, "low")

    subdomain_count = max(0, len(host.split(".")) - len(reg.split("."))) if host and reg else 0
    if subdomain_count >= 3 and not is_allowlisted:
        add("URL-009", "URL structure", f"Excessive subdomains ({subdomain_count})", 15, "medium", host)
    elif subdomain_count == 2 and not is_allowlisted:
        add("URL-009", "URL structure", "Multiple subdomains (2)", 6, "low", host)

    if host.count("-") >= 3 and not is_allowlisted:
        add("URL-010", "URL structure", f"Many hyphens in domain ({host.count('-')})", 10, "medium", host)

    if re.search(r"%[0-9a-f]{2}", full, re.I) and full.lower().count("%") >= 4 and not is_allowlisted:
        add("URL-011", "URL structure", "Heavy percent-encoding obfuscation", 8, "low")

    if parsed.port and parsed.port not in (80, 443):
        add("URL-012", "URL structure", f"Non-standard port ({parsed.port})", 12, "medium", str(parsed.port))

    if len(host) >= 12 and shannon_entropy(host.split(".")[0]) >= 3.8 and not is_allowlisted:
        add("URL-013", "URL structure", "High randomness/entropy in domain label (DGA-like)", 10, "medium", host)

    # 8. Open redirect / embedded URL parameters
    qs = parse_qs(parsed.query, keep_blank_values=False)
    for param, vals in qs.items():
        if param.lower() in REDIRECT_PARAM_NAMES:
            for v in vals:
                if re.search(r"https?://", unquote(v), re.I):
                    redir_host = get_host(unquote(v))
                    if redir_host and registered_domain(redir_host) != reg:
                        add("URL-014", "Redirect", f"Open redirect parameter '{param}' points to '{redir_host}'", 18, "high", v[:80])
                        break
    if re.search(r"https?://", full[8:], re.I) or "//" in parsed.path:
        if not any(x.rule_id == "URL-014" for x in f):
            add("URL-015", "URL structure", "Embedded second URL or '//' in path", 10, "medium")

    # 9. Dangerous file extension in path
    path_low = parsed.path.lower()
    for ext in DANGEROUS_URL_EXTENSIONS:
        if path_low.endswith(ext):
            add("URL-016", "Payload", f"URL points directly to dangerous file type '{ext}'", 25, "high", parsed.path)
            break

    # 10. Reputation: shorteners, suspicious TLDs, abused free hosting
    if host in URL_SHORTENERS or reg in URL_SHORTENERS:
        add("URL-017", "Reputation", "URL shortener obscures final destination", 15, "medium", host)

    if tld in SUSPICIOUS_TLDS and not is_allowlisted:
        add("URL-018", "Reputation", f"High-risk top-level domain '.{tld}'", 12, "medium", f".{tld}")

    hosting_hit = domain_matches(host, FREE_HOSTING_PLATFORMS)
    if hosting_hit:
        add("URL-019", "Reputation", f"Hosted on free/cloud platform '{hosting_hit}' often abused for phishing", 12, "medium", host)

    # 11. Sensitive keywords
    kw = [k for k in SUSPICIOUS_KEYWORDS if k in lowered]
    if kw and not is_allowlisted:
        add("URL-020", "Keywords", f"Sensitive keywords in URL: {', '.join(kw[:5])}",
            min(15, 4 * len(kw)), "low" if len(kw) < 3 else "medium", ", ".join(kw[:5]))

    # 12. Brand impersonation (distinguish hostname vs path to minimize false positives)
    host_low = host.lower()
    path_query_low = unquote(parsed.path + "?" + parsed.query).lower()
    for brand, legit in BRANDS.items():
        if reg in legit or is_allowlisted:
            continue
        if brand in host_low and not is_ip(host):
            add("URL-021", "Impersonation",
                f"Hostname mentions '{brand}' but registered domain is '{reg}' (not official {brand})",
                32, "critical", host)
            break
        if brand in path_query_low and (kw or tld in SUSPICIOUS_TLDS or hosting_hit):
            add("URL-022", "Impersonation",
                f"URL path/query targets '{brand}' on untrusted domain '{reg}' with credential/risk signals",
                18, "high", reg)
            break

    # 13. Optional ML URL score
    if ml_model is not None:
        try:
            prob = ml_model.predict_proba(full)
            report.ml_probability = prob
            if hasattr(ml_model, "explain"):
                report.ml_reasons = ml_model.explain(full)
            if prob >= 0.75:
                add("ML-001", "Machine learning",
                    f"ML URL classifier estimates {prob:.0%} phishing probability (high)",
                    int(round(prob * 30)), "high")
            elif prob >= 0.50:
                add("ML-001", "Machine learning",
                    f"ML URL classifier estimates {prob:.0%} phishing probability (moderate)",
                    int(round(prob * 22)), "medium")
            else:
                add("ML-001", "Machine learning",
                    f"ML URL classifier estimates {prob:.0%} phishing probability (low)",
                    0, "info")
        except Exception as exc:
            add("ML-001", "Machine learning", f"ML scoring unavailable: {exc}", 0, "info")

    # 14. Optional SSRF-safe online enrichment
    if online and not is_ip(host) and _depth < 2:
        enr = enrich_url_online(full)
        report.online = enr
        if enr.dns_resolved is False:
            add("NET-001", "Network / DNS", "Domain does not resolve in DNS (NXDOMAIN)", 15, "medium", host)
        if enr.tls_valid is False:
            add("NET-002", "Network / TLS", f"Invalid or untrusted TLS certificate: {enr.tls_error[:80]}", 20, "high", host)
        elif enr.tls_age_days is not None and enr.tls_age_days <= 14 and not is_allowlisted:
            add("NET-003", "Network / TLS", f"Very recently issued TLS certificate ({enr.tls_age_days} days old)", 10, "medium", enr.tls_issuer)
        if enr.domain_age_days is not None:
            if enr.domain_age_days < 30:
                add("NET-004", "Network / RDAP", f"Newly registered domain ({enr.domain_age_days} days old)", 25, "high", reg)
            elif enr.domain_age_days < 90:
                add("NET-004", "Network / RDAP", f"Young domain ({enr.domain_age_days} days old)", 12, "medium", reg)
        if enr.final_url and enr.final_url != full:
            dest_rep = analyze_url(enr.final_url, blacklist=blacklist, ml_model=ml_model,
                                   allowlist=allowlist, online=False, _depth=_depth + 1)
            add("NET-005", "Redirect", f"Shortener resolves to {dest_rep.host or enr.final_url[:50]} (score {dest_rep.score})",
                max(0, dest_rep.score // 2), "high" if dest_rep.score >= 55 else "info", enr.final_url[:80])

    report.rule_score = sum(x.weight for x in f)
    return report


# --------------------------------------------------------------------------
# HTML & MIME Email parsing
# --------------------------------------------------------------------------
class _DeepHTMLParser(HTMLParser):
    """Inspect HTML for links, forms, meta-refresh, iframes, scripts, and hidden text."""

    def __init__(self):
        super().__init__()
        self.links: List[Tuple[str, str]] = []
        self.forms: List[str] = []
        self.meta_refreshes: List[str] = []
        self.iframes: List[str] = []
        self.script_count: int = 0
        self.hidden_blocks: int = 0
        self._href: Optional[str] = None
        self._text: List[str] = []

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        style = attr_map.get("style", "").lower().replace(" ", "")
        if any(p in style for p in ("display:none", "visibility:hidden", "font-size:0", "opacity:0")):
            self.hidden_blocks += 1

        if t == "a":
            self._href = attr_map.get("href")
            self._text = []
        elif t == "form":
            action = attr_map.get("action", "")
            if action:
                self.forms.append(action)
        elif t == "meta":
            if attr_map.get("http-equiv", "").lower() == "refresh":
                self.meta_refreshes.append(attr_map.get("content", ""))
        elif t == "iframe":
            self.iframes.append(attr_map.get("src", ""))
        elif t == "script":
            self.script_count += 1

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.links.append((self._href, "".join(self._text).strip()))
            self._href = None


def parse_eml_bytes(raw_bytes: bytes) -> Tuple[str, List[AttachmentInfo]]:
    """Parse raw .eml bytes into printable header+body text and structured attachments."""
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    header_names = [
        "From", "To", "Reply-To", "Return-Path", "Subject", "Date",
        "Authentication-Results", "Received-SPF", "DKIM-Signature", "Message-ID",
    ]
    lines: List[str] = []
    for h in header_names:
        for val in msg.get_all(h, []):
            clean_val = " ".join(str(val).splitlines())
            lines.append(f"{h}: {clean_val}")

    body_parts: List[str] = []
    html_part = msg.get_body(preferencelist=("html",))
    plain_part = msg.get_body(preferencelist=("plain",))
    if html_part:
        try:
            body_parts.append(html_part.get_content())
        except Exception:
            pass
    elif plain_part:
        try:
            body_parts.append(plain_part.get_content())
        except Exception:
            pass

    attachments: List[AttachmentInfo] = []
    for part in msg.walk():
        disp = part.get_content_disposition()
        fname = part.get_filename()
        if disp == "attachment" or fname:
            payload = part.get_payload(decode=True) or b""
            sha = hashlib.sha256(payload).hexdigest()
            attachments.append(AttachmentInfo(
                filename=fname or "(unnamed)",
                content_type=part.get_content_type(),
                size=len(payload),
                sha256=sha,
            ))

    return "\n".join(lines) + "\n\n" + "\n".join(body_parts), attachments


def parse_eml_file(path: str) -> str:
    """Read an .eml file and return printable text with headers + body."""
    raw_bytes = Path(path).read_bytes()
    text, _ = parse_eml_bytes(raw_bytes)
    return text


def _inspect_attachments(attachments: List[AttachmentInfo]) -> List[Finding]:
    findings: List[Finding] = []
    for att in attachments:
        fn = att.filename.lower().strip()
        parts = fn.split(".")
        if len(parts) >= 3 and ("." + parts[-1]) in DANGEROUS_ATTACHMENT_EXTS:
            note = f"Double extension masquerading as '.{parts[-2]}' ({att.filename})"
            att.risk_notes.append(note)
            att.risk_score += 35
            findings.append(Finding("Attachment", note, 35, "critical", "ATT-001", att.filename))
            continue

        ext = ("." + parts[-1]) if len(parts) >= 2 else ""
        if ext in (".html", ".htm", ".svg"):
            note = f"HTML/SVG attachment '{att.filename}' (common HTML smuggling vector)"
            att.risk_notes.append(note)
            att.risk_score += 22
            findings.append(Finding("Attachment", note, 22, "high", "ATT-002", att.filename))
        elif ext in DANGEROUS_ATTACHMENT_EXTS:
            note = f"Executable/script/macro attachment '{att.filename}'"
            att.risk_notes.append(note)
            att.risk_score += 30
            findings.append(Finding("Attachment", note, 30, "critical", "ATT-003", att.filename))
        elif ext in ARCHIVE_EXTS:
            note = f"Archive attachment '{att.filename}' (can conceal malicious payloads)"
            att.risk_notes.append(note)
            att.risk_score += 12
            findings.append(Finding("Attachment", note, 12, "medium", "ATT-004", att.filename))
    return findings


def _split_headers_body(raw: str) -> Tuple[Dict[str, str], str]:
    """Parse RFC 5322 headers including folded continuation lines."""
    headers: Dict[str, str] = {}
    lines = raw.splitlines()
    i = 0
    last_key: Optional[str] = None
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            break
        if line[0] in (" ", "\t") and last_key is not None:
            headers[last_key] = (headers[last_key] + " " + line.strip()).strip()
            i += 1
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$", line)
        if m:
            last_key = m.group(1).lower()
            val = m.group(2).strip()
            if last_key in headers:
                headers[last_key] = headers[last_key] + " | " + val
            else:
                headers[last_key] = val
            i += 1
        else:
            break
    if len(headers) >= 2:
        return headers, "\n".join(lines[i:])
    return {}, raw


def _email_domain(addr: str) -> str:
    _, parsed_addr = parseaddr(addr or "")
    target = parsed_addr if "@" in parsed_addr else (addr or "")
    m = re.search(r"@([A-Za-z0-9.-]+)", target)
    return m.group(1).lower().strip(".") if m else ""


def _parse_auth_results(headers: Dict[str, str], from_dom: str, reply_dom: str, rp_dom: str) -> Tuple[AuthSummary, List[Finding]]:
    findings: List[Finding] = []
    auth_raw = (headers.get("authentication-results", "") + " " + headers.get("received-spf", "")).lower()
    summary = AuthSummary(from_domain=from_dom, reply_to_domain=reply_dom, return_path_domain=rp_dom)

    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(pass|fail|softfail|none|neutral|temperror|permerror|bestguesspass)\b", auth_raw)
        status = m.group(1) if m else "unknown"
        if mech == "spf" and status == "unknown":
            m2 = re.match(r"^\s*(pass|fail|softfail|none|neutral)\b", headers.get("received-spf", "").lower())
            if m2:
                status = m2.group(1)
        setattr(summary, mech, status)
        if status in ("fail", "softfail", "permerror"):
            findings.append(Finding("Header / Auth", f"{mech.upper()} authentication failed ({status})", 18, "high", f"HDR-AUTH-{mech.upper()}"))
        elif status == "none" and auth_raw.strip():
            findings.append(Finding("Header / Auth", f"No {mech.upper()} record/signature ({status})", 10, "medium", f"HDR-AUTH-{mech.upper()}"))

    # DMARC alignment check: header.from vs smtp.mailfrom / Return-Path
    from_reg = registered_domain(from_dom) if from_dom else ""
    rp_reg = registered_domain(rp_dom) if rp_dom else ""
    if from_reg and rp_reg and from_reg != rp_reg:
        summary.aligned = False
        findings.append(Finding(
            "Header / Auth",
            f"Envelope Return-Path (@{rp_dom}) does not align with From (@{from_dom})",
            16, "high", "HDR-004", f"{rp_dom} != {from_dom}"
        ))
    elif from_reg:
        summary.aligned = True

    return summary, findings


def analyze_email(
    raw: str,
    blacklist: Optional[Set[str]] = None,
    ml_model=None,
    email_ml_model=None,
    allowlist: Optional[Set[str]] = None,
    attachments: Optional[List[AttachmentInfo]] = None,
    online: bool = False,
) -> EmailReport:
    blacklist = blacklist if blacklist is not None else load_blacklist()
    allowlist = allowlist if allowlist is not None else load_allowlist()
    headers, body = _split_headers_body(raw)
    findings: List[Finding] = []
    auth_summary: Optional[AuthSummary] = None

    # ---- 1. Header checks
    if headers:
        frm = headers.get("from", "")
        reply = headers.get("reply-to", "")
        ret_path = headers.get("return-path", "")
        fd, rd, rpd = _email_domain(frm), _email_domain(reply), _email_domain(ret_path)

        if fd and rd and registered_domain(fd) != registered_domain(rd):
            findings.append(Finding("Header", f"Reply-To domain (@{rd}) differs from From domain (@{fd})", 20, "high", "HDR-001", f"{rd} != {fd}"))

        parsed_name, _ = parseaddr(frm)
        name_part = parsed_name or (frm.rsplit("<", 1)[0].strip() if "<" in frm else "")
        # Email address hidden inside display name: "support@paypal.com" <attacker@evil.tk>
        embedded_email = re.search(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})", name_part)
        if embedded_email:
            emb_dom = _email_domain(embedded_email.group(1))
            if fd and registered_domain(emb_dom) != registered_domain(fd):
                findings.append(Finding("Header", f"Display name contains spoofed email '{embedded_email.group(1)}' vs sender @{fd}", 28, "critical", "HDR-002", frm[:80]))

        shown = re.search(r"([A-Za-z0-9-]+\.[A-Za-z.]{2,})", name_part)
        if shown and fd and registered_domain(shown.group(1).lower()) != registered_domain(fd):
            findings.append(Finding("Header", f"Display name shows '{shown.group(1)}' but sender is @{fd}", 20, "high", "HDR-003", frm[:80]))

        for brand, legit in BRANDS.items():
            if brand in name_part.lower() and fd and registered_domain(fd) not in legit:
                findings.append(Finding("Header", f"Sender display name claims '{brand}' but address is @{fd}", 25, "high", "HDR-005", frm[:80]))
                break

        auth_summary, auth_findings = _parse_auth_results(headers, fd, rd, rpd)
        findings.extend(auth_findings)

        if fd and domain_matches(fd, blacklist):
            findings.append(Finding("Blacklist", f"Sender domain '@{fd}' is blacklisted", 55, "critical", "HDR-006", fd))

    # ---- 2. Text & obfuscation checks
    text = body if headers else raw
    subject = headers.get("subject", "")

    # Detect zero-width / invisible obfuscation characters
    zw_count = sum(text.count(ch) + subject.count(ch) for ch in ZERO_WIDTH_CHARS)
    if zw_count >= 3:
        findings.append(Finding("Obfuscation", f"Invisible zero-width Unicode characters detected ({zw_count} occurrences)", 18, "high", "TXT-008"))

    clean_text = text
    for ch in ZERO_WIDTH_CHARS:
        clean_text = clean_text.replace(ch, "")
    clean_subject = subject
    for ch in ZERO_WIDTH_CHARS:
        clean_subject = clean_subject.replace(ch, "")

    plain_body = html.unescape(re.sub(r"<[^>]+>", " ", clean_text))
    searchable = (html.unescape(clean_subject) + "\n" + plain_body).lower()

    for rule_id, category, weight, patterns in TEXT_RULES:
        hits = [p for p in patterns if re.search(p, searchable, re.I)]
        if hits:
            pts = min(weight * 2, weight + 3 * (len(hits) - 1))
            findings.append(Finding(
                category, f"{len(hits)} matching phrase pattern(s) found",
                pts, "high" if pts >= 18 else "medium", rule_id,
            ))

    letters = [c for c in plain_body if c.isalpha()]
    if len(letters) > 40 and sum(c.isupper() for c in letters) / len(letters) > 0.35:
        findings.append(Finding("Style", "Excessive use of capital letters", 6, "low", "TXT-009"))
    if plain_body.count("!") >= 4:
        findings.append(Finding("Style", "Excessive exclamation marks", 4, "low", "TXT-010"))

    # Optional Email NLP ML Classifier
    email_ml_prob: Optional[float] = None
    if email_ml_model is not None:
        try:
            email_ml_prob = email_ml_model.predict_proba(searchable)
            if email_ml_prob >= 0.75:
                findings.append(Finding("Machine learning", f"Email NLP classifier estimates {email_ml_prob:.0%} phishing probability", int(round(email_ml_prob * 25)), "high", "ML-002"))
            elif email_ml_prob >= 0.50:
                findings.append(Finding("Machine learning", f"Email NLP classifier estimates {email_ml_prob:.0%} phishing probability", int(round(email_ml_prob * 16)), "medium", "ML-002"))
        except Exception:
            pass

    # ---- 3. Deep HTML checks
    anchors = _DeepHTMLParser()
    try:
        anchors.feed(clean_text)
    except Exception:
        pass

    mismatches = 0
    for href, shown in anchors.links:
        hl = (href or "").strip().lower()
        if hl.startswith(("javascript:", "vbscript:", "data:text/html")):
            findings.append(Finding("HTML", f"Dangerous '{hl.split(':', 1)[0]}:' link in HTML body", 25, "high", "HTM-001", href[:60]))
            continue
        looks_like_link = bool(URL_RE.search(shown or "") or BARE_DOMAIN_RE.match((shown or "").strip()))
        if hl.startswith("http") and looks_like_link:
            real = registered_domain(get_host(href))
            visible = registered_domain(get_host(shown))
            if real and visible and real != visible:
                mismatches += 1
                findings.append(Finding("Link mismatch", f"Link text shows '{visible}' but goes to '{real}'", 25, "high", "HTM-002", f"{visible} -> {real}"))
                if mismatches >= 2:
                    break

    for action in anchors.forms:
        findings.append(Finding("HTML", f"Embedded <form> submitting to '{action[:60]}'", 25, "high", "HTM-003", action[:60]))
        break
    for meta in anchors.meta_refreshes:
        if "url=" in meta.lower():
            findings.append(Finding("HTML", "HTML <meta http-equiv='refresh'> auto-redirect detected", 18, "high", "HTM-004", meta[:60]))
            break
    if anchors.iframes:
        findings.append(Finding("HTML", f"Embedded <iframe> tag(s) in email ({len(anchors.iframes)})", 15, "medium", "HTM-005"))
    if anchors.script_count > 0:
        findings.append(Finding("HTML", f"Embedded <script> tag(s) in email ({anchors.script_count})", 18, "high", "HTM-006"))
    if anchors.hidden_blocks >= 2:
        findings.append(Finding("HTML", f"Hidden CSS text blocks detected ({anchors.hidden_blocks})", 12, "medium", "HTM-007"))

    # ---- 4. Attachment checks
    att_list = attachments or []
    if att_list:
        findings.extend(_inspect_attachments(att_list))

    # ---- 5. URL analysis
    urls = extract_urls(clean_text)
    for href, _ in anchors.links:
        if href and href.lower().startswith("http") and href not in urls:
            urls.append(href)
    url_reports = [
        analyze_url(u, blacklist=blacklist, ml_model=ml_model, allowlist=allowlist, online=online)
        for u in urls[:25]
    ]

    # ---- 6. Subscore breakdown & calibrated total
    header_score = sum(x.weight for x in findings if x.category.startswith("Header") or x.category == "Blacklist")
    html_score = sum(x.weight for x in findings if x.category in ("HTML", "Link mismatch"))
    att_score = sum(x.weight for x in findings if x.category == "Attachment")
    content_score = sum(x.weight for x in findings) - header_score - html_score - att_score
    max_url_score = max((r.score for r in url_reports), default=0)
    extra_urls = sum(1 for r in url_reports if r.score >= 40) - 1

    raw_total = sum(x.weight for x in findings) + 0.8 * max_url_score + max(0, extra_urls) * 5
    score = int(min(100, round(raw_total)))
    verdict = verdict_for(score)

    high_signals = sum(1 for x in findings if x.severity in ("critical", "high")) + sum(1 for r in url_reports if r.score >= 55)
    if (score >= 70 and high_signals >= 2) or (score <= 15 and not url_reports):
        confidence = "High"
    elif high_signals >= 1 or score >= 35:
        confidence = "Medium"
    else:
        confidence = "Low" if score > 15 else "High"

    return EmailReport(
        score=score,
        verdict=verdict,
        findings=findings,
        url_reports=url_reports,
        headers=headers,
        attachments=att_list,
        auth=auth_summary,
        email_ml_probability=email_ml_prob,
        confidence=confidence,
        subscores={
            "header": min(100, header_score),
            "content": min(100, content_score),
            "html": min(100, html_score),
            "attachment": min(100, att_score),
            "url": max_url_score,
        },
    )


def analyze_eml_file(
    path: str,
    blacklist: Optional[Set[str]] = None,
    ml_model=None,
    email_ml_model=None,
    allowlist: Optional[Set[str]] = None,
    online: bool = False,
) -> EmailReport:
    """Parse and analyze an .eml file including all MIME attachments."""
    text, attachments = parse_eml_bytes(Path(path).read_bytes())
    return analyze_email(
        text,
        blacklist=blacklist,
        ml_model=ml_model,
        email_ml_model=email_ml_model,
        allowlist=allowlist,
        attachments=attachments,
        online=online,
    )


def verdict_for(score: int) -> str:
    if score >= 55:
        return "PHISHING"
    if score >= 28:
        return "SUSPICIOUS"
    return "LIKELY SAFE"

"""
threat_intel.py - Domain intelligence, homograph/typosquatting detection,
allowlist/blacklist management, and optional SSRF-guarded online enrichment.
"""

from __future__ import annotations

import datetime as _dt
import http.client
import ipaddress
import json
import socket
import ssl
import unicodedata
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent
BLACKLIST_FILE = BASE_DIR / "blacklist.txt"
ALLOWLIST_FILE = BASE_DIR / "allowlist.txt"

# Multi-level public suffixes (extended PSL subset for accurate registered_domain)
MULTI_LEVEL_SUFFIXES: Set[str] = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.in", "net.in", "org.in", "ac.in", "gov.in", "edu.in", "res.in", "gen.in",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp", "gr.jp",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "co.za", "org.za", "gov.za", "ac.za", "net.za",
    "co.nz", "org.nz", "govt.nz", "ac.nz", "net.nz",
    "com.sg", "org.sg", "gov.sg", "edu.sg", "net.sg",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.hk", "org.hk", "gov.hk", "edu.hk",
    "com.tw", "org.tw", "gov.tw", "edu.tw",
    "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "com.tr", "org.tr", "gov.tr", "edu.tr", "bel.tr",
    "com.ar", "org.ar", "gov.ar", "edu.ar",
    "com.my", "org.my", "gov.my", "edu.my",
    "com.ph", "org.ph", "gov.ph", "edu.ph",
    "co.id", "or.id", "go.id", "ac.id", "web.id",
    "com.vn", "org.vn", "gov.vn", "edu.vn",
    "com.ua", "org.ua", "gov.ua", "edu.ua",
    "co.il", "org.il", "gov.il", "ac.il",
    "com.sa", "org.sa", "gov.sa", "edu.sa",
    "ae.org", "co.ae", "gov.ae", "ac.ae",
    "eu.org", "uk.com", "us.com", "de.com", "br.com", "cn.com",
}

# Abused free-hosting / serverless / cloud-storage platforms often used to host phishing kits
FREE_HOSTING_PLATFORMS: Set[str] = {
    "pages.dev", "workers.dev", "r2.dev",
    "netlify.app", "vercel.app", "now.sh",
    "web.app", "firebaseapp.com", "appspot.com", "sites.google.com",
    "storage.googleapis.com", "storage.cloud.google.com",
    "github.io", "gitlab.io", "bitbucket.io",
    "herokuapp.com", "azurewebsites.net", "blob.core.windows.net",
    "s3.amazonaws.com", "cloudfront.net",
    "000webhostapp.com", "blogspot.com", "wordpress.com",
    "wixsite.com", "weebly.com", "godaddysites.com", "carrd.co",
    "webflow.io", "glitch.me", "replit.dev", "repl.co",
    "duckdns.org", "no-ip.org", "ddns.net",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "serveo.net",
    "ipfs.io", "dweb.link",
}

URL_SHORTENERS: Set[str] = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "v.gd",
    "s.id", "clck.ru", "adf.ly", "shorte.st", "bl.ink", "t2m.io", "lnkd.in",
    "youtu.be", "aka.ms", "fb.me", "amzn.to",
}

# Brand -> set of official registered domains
BRANDS: Dict[str, Set[str]] = {
    "paypal": {"paypal.com", "paypalobjects.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.ca", "amazonaws.com", "amzn.to"},
    "google": {"google.com", "gmail.com", "google.co.in", "google.co.uk", "googleapis.com", "googleusercontent.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "aka.ms", "azure.com"},
    "apple": {"apple.com", "icloud.com", "me.com"},
    "facebook": {"facebook.com", "fb.com", "fb.me", "meta.com"},
    "netflix": {"netflix.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com", "lnkd.in"},
    "whatsapp": {"whatsapp.com"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com", "acrobat.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "zoom": {"zoom.us", "zoom.com"},
    "github": {"github.com", "githubusercontent.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com", "binance.us"},
    "chase": {"chase.com", "jpmorgan.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "wellsfargo": {"wellsfargo.com"},
    "citibank": {"citi.com", "citibank.com"},
    "hdfc": {"hdfcbank.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"},
    "icici": {"icicibank.com"},
    "axis": {"axisbank.com"},
    "kotak": {"kotak.com", "kotakbank.com"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
}

# Confusable Cyrillic / Greek / special characters mapped to ASCII Latin equivalents
CONFUSABLE_MAP: Dict[str, str] = {
    # Cyrillic lowercase
    "\u0430": "a", "\u0435": "e", "\u0456": "i", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0458": "j",
    "\u043a": "k", "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b",
    "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w",
    # Cyrillic uppercase
    "\u0410": "a", "\u0412": "b", "\u0415": "e", "\u041a": "k", "\u041c": "m",
    "\u041d": "h", "\u041e": "o", "\u0420": "p", "\u0421": "c", "\u0422": "t",
    "\u0423": "y", "\u0425": "x", "\u0406": "i", "\u0405": "s", "\u0408": "j",
    # Greek
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03bf": "o", "\u03c1": "p",
    "\u03c5": "u", "\u03ba": "k", "\u03bd": "v", "\u03c4": "t", "\u03c7": "x",
    "\u0391": "a", "\u0392": "b", "\u0395": "e", "\u0396": "z", "\u0397": "h",
    "\u0399": "i", "\u039a": "k", "\u039c": "m", "\u039d": "n", "\u039f": "o",
    "\u03a1": "p", "\u03a4": "t", "\u03a5": "y", "\u03a7": "x",
    # Latin lookalikes
    "\u0131": "i",  # dotless i
    "\u0261": "g",
    "\u0251": "a",
}

ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\ufeff", "\u00ad", "\u2060", "\u180e")


# --------------------------------------------------------------------------
# Domain list helpers
# --------------------------------------------------------------------------
def load_domain_list(path: Path) -> Set[str]:
    domains: Set[str] = set()
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            line = line.strip().lower()
            if line and not line.startswith("#"):
                domains.add(line)
    except FileNotFoundError:
        pass
    return domains


def add_domain_to_list(domain: str, path: Path) -> None:
    domain = domain.strip().lower()
    if not domain:
        return
    existing = load_domain_list(path)
    if domain not in existing:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(domain + "\n")


def domain_matches(host: str, domain_set: Set[str]) -> Optional[str]:
    """Return matching entry if host equals or is a subdomain of an entry."""
    host = host.lower().strip(".")
    if not host:
        return None
    parts = host.split(".")
    for i in range(len(parts)):
        candidate = ".".join(parts[i:])
        if candidate in domain_set:
            return candidate
    return None


def registered_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in MULTI_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


# --------------------------------------------------------------------------
# IDN / Homograph / Typosquatting detection
# --------------------------------------------------------------------------
def decode_punycode(host: str) -> Tuple[str, bool]:
    """Decode IDNA punycode host to Unicode. Returns (decoded, has_punycode)."""
    if not host:
        return "", False
    has_puny = "xn--" in host.lower()
    if not has_puny:
        return host, False
    try:
        decoded = host.encode("ascii").decode("idna")
        return decoded, True
    except Exception:
        return host, True


def _char_script(ch: str) -> str:
    if not ch.isalpha():
        return "COMMON"
    name = unicodedata.name(ch, "")
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "HAN", "HIRAGANA", "KATAKANA"):
        if script in name:
            return script
    return "OTHER"


def detect_homograph(host: str) -> Tuple[bool, str, str]:
    """
    Detect IDN homograph / mixed-script confusable domains.
    Returns (is_suspicious, decoded_host, reason).
    """
    decoded, has_puny = decode_punycode(host)
    non_ascii = any(ord(c) > 127 for c in decoded)
    if not has_puny and not non_ascii:
        return False, host, ""

    scripts = {_char_script(c) for c in decoded if c.isalpha()} - {"COMMON"}
    has_confusable = any(c in CONFUSABLE_MAP for c in decoded)
    if len(scripts) > 1:
        return True, decoded, f"Mixed Unicode scripts ({', '.join(sorted(scripts))}) in '{decoded}'"
    if has_confusable:
        skeleton = "".join(CONFUSABLE_MAP.get(c, c) for c in decoded)
        return True, decoded, f"Confusable Unicode characters in '{decoded}' (looks like '{skeleton}')"
    if has_puny:
        return True, decoded, f"Punycode IDN domain ('{host}' -> '{decoded}')"
    return False, decoded, ""


def _damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return max(la, lb)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def _normalize_leetspeak(s: str) -> str:
    s = "".join(CONFUSABLE_MAP.get(c, c) for c in s.lower())
    s = s.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    trans = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})
    return s.translate(trans)


def detect_typosquatting(host: str, allowlist: Optional[Set[str]] = None) -> Optional[Tuple[str, str]]:
    """
    Check if the domain (or its SLD label) is a typosquat / leetspeak spoof of a known brand.
    Returns (brand, reason) or None.
    """
    if not host:
        return None
    reg = registered_domain(host)
    if allowlist and domain_matches(host, allowlist):
        return None
    for legit_set in BRANDS.values():
        if reg in legit_set:
            return None

    decoded, _ = decode_punycode(host)
    sld = registered_domain(decoded).split(".")[0]
    norm_sld = _normalize_leetspeak(sld)
    # Also test with '1' -> 'i' in addition to 'l'
    norm_sld_i = _normalize_leetspeak(sld).replace("l", "i")

    # Split hyphenated tokens in SLD and subdomains
    host_tokens = [t for t in decoded.replace(".", "-").split("-") if len(t) >= 4]
    candidates = {sld, norm_sld, norm_sld_i}
    for tok in host_tokens:
        candidates.add(tok)
        candidates.add(_normalize_leetspeak(tok))
        candidates.add(_normalize_leetspeak(tok).replace("l", "i"))

    for brand in BRANDS:
        if len(brand) < 4:
            continue
        for cand in candidates:
            if cand == brand and sld != brand:
                return brand, f"Leetspeak/obfuscated brand token '{sld}' impersonating '{brand}'"
            if cand == brand and reg not in BRANDS[brand]:
                return brand, f"Domain '{reg}' impersonates brand '{brand}'"
            dist = _damerau_levenshtein(cand, brand)
            max_dist = 1 if len(brand) <= 6 else 2
            if 0 < dist <= max_dist and abs(len(cand) - len(brand)) <= 1:
                return brand, f"Typosquatting: '{reg}' closely resembles '{brand}' (edit distance {dist})"
    return None


# --------------------------------------------------------------------------
# Optional SSRF-safe online enrichment (DNS, TLS, RDAP, Redirects)
# --------------------------------------------------------------------------
@dataclass
class OnlineEnrichment:
    dns_resolved: Optional[bool] = None
    ips: List[str] = field(default_factory=list)
    tls_valid: Optional[bool] = None
    tls_issuer: str = ""
    tls_age_days: Optional[int] = None
    tls_error: str = ""
    domain_age_days: Optional[int] = None
    registrar: str = ""
    redirect_chain: List[str] = field(default_factory=list)
    final_url: Optional[str] = None
    errors: List[str] = field(default_factory=list)


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or
                    ip.is_multicast or ip.is_reserved or ip.is_unspecified)
    except ValueError:
        return False


def _resolve_public_ips(host: str) -> List[str]:
    ips: List[str] = []
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips


def enrich_url_online(url: str, timeout: float = 3.0) -> OnlineEnrichment:
    """
    Perform safe, SSRF-guarded online checks: DNS, TLS cert, RDAP domain age,
    and redirect unshortening. Never connects to private/loopback IPs.
    """
    res = OnlineEnrichment()
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return res

    # 1. DNS resolution + SSRF check
    try:
        ips = _resolve_public_ips(host)
        res.dns_resolved = len(ips) > 0
        res.ips = ips
        if not ips or not all(_is_public_ip(ip) for ip in ips):
            res.errors.append("Host resolves to non-public IP; skipping active probes")
            return res
    except socket.gaierror:
        res.dns_resolved = False
        res.errors.append("DNS resolution failed (NXDOMAIN / unreachable)")
        return res
    except Exception as exc:
        res.errors.append(f"DNS check error: {exc}")
        return res

    # 2. TLS certificate check (if HTTPS or port 443)
    if parsed.scheme == "https":
        port = parsed.port or 443
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((ips[0], port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    res.tls_valid = True
                    issuer_parts = dict(x[0] for x in cert.get("issuer", ()))
                    res.tls_issuer = issuer_parts.get("organizationName", "") or issuer_parts.get("commonName", "")
                    not_before = cert.get("notBefore")
                    if not_before:
                        dt = _dt.datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=_dt.timezone.utc)
                        res.tls_age_days = max(0, (_dt.datetime.now(_dt.timezone.utc) - dt).days)
        except Exception as exc:
            res.tls_valid = False
            res.tls_error = str(exc)

    # 3. RDAP domain age check (standard JSON over HTTPS)
    reg = registered_domain(host)
    if reg and "." in reg:
        try:
            req = urllib.request.Request(
                f"https://rdap.org/domain/{reg}",
                headers={"Accept": "application/rdap+json", "User-Agent": "PhishingDetector/2.0"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read(200_000).decode("utf-8", errors="replace"))
                for ev in data.get("events", []):
                    if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                        date_str = ev["eventDate"][:10]
                        reg_dt = _dt.datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=_dt.timezone.utc)
                        res.domain_age_days = max(0, (_dt.datetime.now(_dt.timezone.utc) - reg_dt).days)
                        break
                for ent in data.get("entities", []):
                    if "registrar" in ent.get("roles", []):
                        vcard = ent.get("vcardArray", [None, []])[1]
                        for item in vcard:
                            if item[0] == "fn":
                                res.registrar = str(item[3])
                                break
        except Exception:
            pass  # RDAP optional; some TLDs do not support rdap.org

    # 4. Safe redirect unshortening (HEAD only, manual hops, SSRF-guarded)
    if reg in URL_SHORTENERS or host in URL_SHORTENERS:
        cur = url
        chain = [cur]
        for _ in range(4):
            p = urlparse(cur)
            if p.scheme not in ("http", "https") or not p.hostname:
                break
            try:
                hop_ips = _resolve_public_ips(p.hostname)
                if not hop_ips or not all(_is_public_ip(ip) for ip in hop_ips):
                    break
                conn_cls = http.client.HTTPSConnection if p.scheme == "https" else http.client.HTTPConnection
                conn = conn_cls(p.hostname, p.port or (443 if p.scheme == "https" else 80), timeout=timeout)
                path = (p.path or "/") + (f"?{p.query}" if p.query else "")
                conn.request("HEAD", path, headers={"User-Agent": "PhishingDetector/2.0"})
                r = conn.getresponse()
                loc = r.getheader("Location")
                conn.close()
                if r.status in (301, 302, 303, 307, 308) and loc:
                    if loc.startswith("/"):
                        loc = f"{p.scheme}://{p.netloc}{loc}"
                    chain.append(loc)
                    cur = loc
                else:
                    break
            except Exception:
                break
        if len(chain) > 1:
            res.redirect_chain = chain
            res.final_url = chain[-1]

    return res

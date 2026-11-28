"""URL feature extraction.

SAFETY NOTE: this file only READS the text of a URL.
It never opens the URL, never downloads anything and never contacts the website.
"""
import math
import re
from urllib.parse import urlparse

import tldextract

# Offline extractor: uses the suffix list that ships inside the library (no internet needed).
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "update", "secure", "account", "banking", "confirm",
    "password", "wallet", "support", "billing", "invoice", "unlock", "suspend", "alert",
    "webscr", "authenticate", "recover", "validate",
]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy"}
RISKY_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "work", "zip", "mov",
              "icu", "cyou", "buzz", "rest", "support"}
BRANDS = ["paypal", "microsoft", "google", "apple", "amazon", "netflix", "facebook", "instagram",
          "whatsapp", "linkedin", "dropbox", "docusign", "office365", "outlook", "sbi", "hdfc",
          "icici", "paytm"]

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "query_length", "num_dots", "num_hyphens",
    "num_digits", "digit_ratio", "num_special_chars", "has_at_symbol", "has_ip_host",
    "subdomain_depth", "is_https", "has_port", "suspicious_word_count", "host_entropy",
    "risky_tld", "is_shortener", "has_punycode", "brand_in_subdomain_or_path",
    "double_slash_in_path", "host_hyphens", "longest_token_length", "num_params",
]


def normalize_url(url: str) -> str:
    """Lower-case the host, add a scheme if missing, drop the #fragment."""
    url = (url or "").strip()
    if not url:
        return ""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        port = f":{parsed.port}" if parsed.port else ""
    except ValueError:
        return url
    path = parsed.path or ""
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme.lower()}://{host}{port}{path}{query}"


def split_url(url: str) -> dict:
    """Return host, registered domain, subdomain and suffix."""
    norm = normalize_url(url)
    parsed = urlparse(norm)
    host = parsed.hostname or ""
    base = {"normalized": norm, "host": host, "path": parsed.path,
            "query": parsed.query, "scheme": parsed.scheme}
    if IP_RE.match(host):
        base.update({"domain": host, "subdomain": "", "suffix": "", "registered_domain": host})
        return base
    ext = _EXTRACT(host)
    base.update({"domain": ext.domain, "subdomain": ext.subdomain, "suffix": ext.suffix,
                 "registered_domain": ".".join(p for p in [ext.domain, ext.suffix] if p)})
    return base


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {c: text.count(c) for c in set(text)}
    return -sum((n / len(text)) * math.log2(n / len(text)) for n in counts.values())


def extract_features(url: str) -> dict:
    """Return a dictionary of numeric features (same order as FEATURE_NAMES)."""
    parts = split_url(url)
    norm, host, path, query = parts["normalized"], parts["host"], parts["path"], parts["query"]
    lower = norm.lower()
    sub = parts["subdomain"]
    tokens = [t for t in re.split(r"[^a-zA-Z0-9]+", lower.split("://", 1)[-1]) if t]
    digits = sum(ch.isdigit() for ch in norm)
    brand_hit = any(b in sub or b in path.lower() for b in BRANDS) and parts["domain"] not in BRANDS
    try:
        has_port = urlparse(norm).port is not None
    except ValueError:
        has_port = False
    return {
        "url_length": len(norm),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": host.count("."),
        "num_hyphens": norm.count("-"),
        "num_digits": digits,
        "digit_ratio": digits / max(len(norm), 1),
        "num_special_chars": sum(norm.count(c) for c in "@?&=_%~"),
        "has_at_symbol": int("@" in norm),
        "has_ip_host": int(bool(IP_RE.match(host))),
        "subdomain_depth": len([s for s in sub.split(".") if s]) if sub else 0,
        "is_https": int(parts["scheme"] == "https"),
        "has_port": int(has_port),
        "suspicious_word_count": sum(lower.count(w) for w in SUSPICIOUS_WORDS),
        "host_entropy": round(_entropy(host), 4),
        "risky_tld": int(parts["suffix"].split(".")[-1] in RISKY_TLDS) if parts["suffix"] else 0,
        "is_shortener": int(parts["registered_domain"] in SHORTENERS),
        "has_punycode": int("xn--" in host),
        "brand_in_subdomain_or_path": int(brand_hit),
        "double_slash_in_path": int("//" in path),
        "host_hyphens": host.count("-"),
        "longest_token_length": max((len(t) for t in tokens), default=0),
        "num_params": len([p for p in query.split("&") if p]),
    }


def feature_vector(url: str) -> list:
    f = extract_features(url)
    return [f[name] for name in FEATURE_NAMES]

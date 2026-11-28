"""Domain analysis: explains WHY a domain looks suspicious, using simple readable rules.

These rules are an explanation aid. They sit NEXT TO the trained model, not instead of it.
Nothing here contacts the internet (no DNS, no WHOIS). Live domain-age / DNS checks are future work.
"""
from core.url_features import BRANDS, SHORTENERS, extract_features, split_url


def _edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def lookalike_brand(domain_label: str):
    """Return a brand name if the label is 1-2 letters away from it (e.g. paypa1 -> paypal)."""
    label = domain_label.lower()
    if label in BRANDS:
        return None  # exact brand label: could be the real site, so no look-alike warning
    fixed = label.replace("0", "o").replace("1", "l").replace("3", "e")
    for brand in BRANDS:
        if len(brand) >= 5 and abs(len(fixed) - len(brand)) <= 2 and _edit_distance(fixed, brand) <= 2:
            return brand
    return None


def analyze_domain(url_or_domain: str) -> dict:
    parts = split_url(url_or_domain)
    f = extract_features(url_or_domain)
    findings = []

    def add(code, severity, text, weight):
        findings.append({"code": code, "severity": severity, "reason": text, "weight": weight})

    if f["has_ip_host"]:
        add("IP_HOST", "high", "The address uses a raw IP number instead of a normal domain name.", 0.30)
    if f["has_punycode"]:
        add("PUNYCODE", "high", "The domain uses punycode (xn--), which can hide look-alike characters.", 0.25)
    if f["has_at_symbol"]:
        add("AT_SYMBOL", "high", "The URL contains '@'. Browsers ignore the text before it, which can hide the real host.", 0.25)
    brand = lookalike_brand(parts["domain"])
    if brand:
        add("LOOKALIKE", "high", f"The domain name '{parts['domain']}' looks like the brand '{brand}'.", 0.30)
    if f["brand_in_subdomain_or_path"]:
        add("BRAND_MISUSE", "high", "A well-known brand name appears in the subdomain or path, but the main domain is different.", 0.25)
    if f["subdomain_depth"] >= 3:
        add("MANY_SUBDOMAINS", "medium", f"The domain has {f['subdomain_depth']} subdomain levels, which is unusual.", 0.15)
    if f["host_hyphens"] >= 2:
        add("MANY_HYPHENS", "medium", f"The host name has {f['host_hyphens']} hyphens.", 0.10)
    if f["risky_tld"]:
        add("RISKY_TLD", "medium", f"The domain ends in '.{parts['suffix']}', a suffix often seen in abuse reports.", 0.12)
    if parts["registered_domain"] in SHORTENERS:
        add("SHORTENER", "medium", "This is a link-shortening service, so the real destination is hidden.", 0.15)
    if f["suspicious_word_count"] >= 2:
        add("KEYWORDS", "medium", f"The URL contains {f['suspicious_word_count']} words such as login / verify / secure / update.", 0.15)
    if f["host_entropy"] > 3.6 and f["host_length"] > 14:
        add("RANDOM_LOOKING", "medium", "The host name looks random (high character entropy).", 0.10)
    if not f["is_https"]:
        add("NO_HTTPS", "low", "The link does not use HTTPS.", 0.05)
    if f["url_length"] > 90:
        add("LONG_URL", "low", f"The URL is long ({f['url_length']} characters).", 0.05)
    if f["has_port"]:
        add("PORT", "low", "The URL uses a non-standard port.", 0.05)

    score = min(1.0, sum(x["weight"] for x in findings))
    return {
        "input": url_or_domain,
        "host": parts["host"],
        "registered_domain": parts["registered_domain"],
        "subdomain": parts["subdomain"],
        "suffix": parts["suffix"],
        "findings": sorted(findings, key=lambda x: -x["weight"]),
        "rule_score": round(score, 3),
        "note": "Rule score is an explanation aid only. DNS, WHOIS and domain-age checks are NOT performed (future work).",
    }

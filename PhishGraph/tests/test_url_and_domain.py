from core.domain_analysis import analyze_domain, lookalike_brand
from core.url_features import FEATURE_NAMES, extract_features, feature_vector, normalize_url, split_url


def test_normalize_adds_scheme_and_lowercases_host():
    assert normalize_url("Example.COM/Path#frag") == "http://example.com/Path"


def test_split_url_parts():
    p = split_url("https://login.secure.paypa1-verify.xyz/a")
    assert p["registered_domain"] == "paypa1-verify.xyz" and p["subdomain"] == "login.secure"


def test_feature_vector_matches_names():
    assert len(feature_vector("http://a.com")) == len(FEATURE_NAMES)


def test_ip_host_detected():
    assert extract_features("http://203.0.113.9/login")["has_ip_host"] == 1


def test_lookalike():
    assert lookalike_brand("paypa1") == "paypal"
    assert lookalike_brand("paypal") is None


def test_suspicious_domain_scores_higher_than_clean():
    bad = analyze_domain("http://secure-login.paypa1-verify.xyz/account/update")["rule_score"]
    good = analyze_domain("https://www.wikipedia.org/")["rule_score"]
    assert bad > 0.4 > good


def test_bad_input_does_not_crash():
    assert isinstance(analyze_domain("not a url at all !!!"), dict)

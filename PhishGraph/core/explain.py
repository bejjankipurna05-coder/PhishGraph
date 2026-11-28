"""Explainable detection: turn a score into evidence a person can read.

Three kinds of evidence are produced:
 1. URL: which features pushed the score up (Logistic-Regression-style contribution, or tree importance x value).
 2. Graph: 'occlusion' importance. We remove one node at a time and measure how much the GNN risk score drops.
    A big drop = that node matters. This is simple, honest and works for any model.
 3. Paths: the chain of relationships (for example Outlook -> PowerShell -> evil domain) found in the graph.
Attention weights are NOT presented as a full explanation.
"""
import networkx as nx
import numpy as np

from core.url_features import FEATURE_NAMES, extract_features


def explain_url_features(model_bundle, url, top_k=6):
    """Return the features that pushed the score up (or down) for THIS url.

    Method ("what if this looked normal?"): for each feature we replace its value with the typical value seen in
    benign training URLs and measure how much the phishing probability drops. A big drop = that feature mattered.
    This works for every model type (Logistic Regression, Random Forest, XGBoost).
    """
    feats = extract_features(url)
    vec = np.array([[feats[n] for n in FEATURE_NAMES]], dtype=float)
    model = model_bundle["model"]
    median = np.array(model_bundle.get("benign_median", np.zeros(len(FEATURE_NAMES))), dtype=float)
    try:
        base = float(model.predict_proba(vec)[0, 1])
        variants = np.repeat(vec, len(FEATURE_NAMES), axis=0)
        for i in range(len(FEATURE_NAMES)):
            variants[i, i] = median[i]
        drops = base - model.predict_proba(variants)[:, 1]
    except Exception:
        return []
    order = np.argsort(-np.abs(drops))[:top_k]
    return [{"feature": FEATURE_NAMES[i], "value": round(float(vec[0][i]), 3), "weight": round(float(drops[i]), 4),
             "text": _FEATURE_TEXT.get(FEATURE_NAMES[i], FEATURE_NAMES[i])} for i in order if abs(drops[i]) > 1e-6]


_FEATURE_TEXT = {
    "url_length": "Length of the whole URL", "host_length": "Length of the host name", "path_length": "Length of the path",
    "query_length": "Length of the query string", "num_dots": "Number of dots in the host", "num_hyphens": "Hyphens in the URL",
    "num_digits": "Digits in the URL", "digit_ratio": "Share of characters that are digits", "num_special_chars": "Special characters (@ ? & = _ % ~)",
    "has_at_symbol": "Contains '@'", "has_ip_host": "Host is a raw IP address", "subdomain_depth": "Number of subdomain levels",
    "is_https": "Uses HTTPS", "has_port": "Uses a non-standard port", "suspicious_word_count": "Words like login / verify / secure",
    "host_entropy": "Randomness of the host name", "risky_tld": "Domain suffix often seen in abuse", "is_shortener": "Link shortener",
    "has_punycode": "Punycode (xn--) in host", "brand_in_subdomain_or_path": "Brand name used outside its own domain",
    "double_slash_in_path": "Double slash inside the path", "host_hyphens": "Hyphens in the host name",
    "longest_token_length": "Longest word-like token", "num_params": "Number of query parameters",
}


def _logit(p):
    p = min(max(p, 1e-6), 1 - 1e-6)
    return float(np.log(p / (1 - p)))


def occlusion_importance(logit_fn, G, top_k=8):
    """logit_fn(G) -> the model's raw score (logit) for the graph.

    We remove one node at a time and measure how much the raw score drops. Raw scores are used instead of
    probabilities because a confident model sits at 0.9999 and the probability barely moves.
    Scores are scaled so the most important node gets 1.0.
    Returns (base_probability, top_nodes, all_scores).
    """
    base_logit = logit_fn(G)
    raw = {}
    for node in list(G.nodes):
        H = G.copy()
        H.remove_node(node)
        if H.number_of_nodes() == 0:
            continue
        raw[node] = max(0.0, base_logit - logit_fn(H))
    top_raw = max(raw.values(), default=0.0)
    scores = {n: (v / top_raw if top_raw > 0 else 0.0) for n, v in raw.items()}
    top = dict(sorted(scores.items(), key=lambda kv: (-kv[1], -G.nodes[kv[0]].get("hint", 0)))[:top_k])
    base_prob = float(1 / (1 + np.exp(-base_logit)))
    return base_prob, top, scores


def suspicious_paths(G, max_paths=4):
    """Find readable chains such as  winword.exe -> powershell.exe -> evil.domain  in the graph."""
    hot = [n for n, d in G.nodes(data=True) if d.get("hint", 0) >= 0.9 and d["ntype"] in ("domain", "url", "registry", "api", "file")]
    roots = [n for n, d in G.nodes(data=True) if d["ntype"] == "process" and G.in_degree(n) == 0]
    U = G.to_undirected(as_view=False)
    paths = []
    for r in roots:
        for h in hot:
            if nx.has_path(U, r, h):
                p = nx.shortest_path(G.to_undirected(), r, h)
                if len(p) >= 2:
                    paths.append(p)
    paths = sorted(paths, key=lambda p: (-len(p)))[:max_paths]
    return [[{"id": n, "label": G.nodes[n]["label"], "type": G.nodes[n]["ntype"]} for n in p] for p in paths]


def node_evidence(G, node_scores, limit=8):
    """Plain-language evidence lines for the alert page."""
    lines = []
    for n, s in sorted(node_scores.items(), key=lambda kv: (-kv[1], -G.nodes[kv[0]].get('hint', 0)))[:limit]:
        d = G.nodes[n]
        why = []
        if d.get("note"):
            why.append(d["note"])
        why += d.get("reasons", [])[:2]
        if d["ntype"] == "api" and d.get("hint", 0) >= 0.9:
            why.append("API commonly used for process injection, encryption or downloading (heuristic list)")
        if d["ntype"] == "registry" and d.get("hint", 0) >= 0.9:
            why.append("Start-up (Run) registry key: a common persistence location")
        if d["ntype"] == "file" and d.get("hint", 0) >= 0.9:
            why.append("File name ends with an 'encrypted/locked' style extension")
        if d["ntype"] == "file" and 0.5 < d.get("hint", 0) < 0.9:
            why.append("Executable/script written to a Temp, AppData or Downloads folder")
        if d["ntype"] == "network" and d.get("hint", 0) > 0:
            why.append("Connection to a non-standard port")
        lines.append({"node": d["label"], "type": d["ntype"], "importance": round(float(s), 4), "why": why})
    return lines

"""The 'brain' that the web app calls: loads trained models, scores URLs and behaviour graphs, makes alerts."""
import json
import time

import joblib
import numpy as np

import config
from core import db
from core.domain_analysis import analyze_domain
from core.explain import explain_url_features, node_evidence, occlusion_importance, suspicious_paths
from core.graph_builder import build_graph, graph_to_json, graph_to_tensors, graph_summary_features
from core.url_features import feature_vector, split_url

_cache = {}


def verdict_for(score: float) -> str:
    if score >= config.MALICIOUS_THRESHOLD:
        return "Malicious"
    if score >= config.SUSPICIOUS_THRESHOLD:
        return "Suspicious"
    return "Benign"


def severity_for(score: float) -> str:
    return "high" if score >= config.MALICIOUS_THRESHOLD else "medium" if score >= config.SUSPICIOUS_THRESHOLD else "low"


def load_url_model():
    if "url" not in _cache:
        path = config.MODEL_DIR / "url_model.joblib"
        _cache["url"] = None
        if path.exists():
            try:
                _cache["url"] = joblib.load(path)
            except Exception as exc:  # e.g. saved with a different scikit-learn version -> retrain
                _cache["url_error"] = str(exc)
    return _cache["url"]


def load_gnn():
    if "gnn" not in _cache:
        best = config.MODEL_DIR / "gnn_best.json"
        _cache["gnn"] = None
        if best.exists():
            try:
                import torch
                from core.gnn_models import GraphClassifier
                info = json.loads(best.read_text())
                ck = torch.load(config.MODEL_DIR / info["file"], map_location="cpu")
                m = GraphClassifier(ck["kind"], ck["d_in"], ck["d_hidden"], ck["n_layers"])
                m.load_state_dict(ck["state"])
                m.eval()
                _cache["gnn"] = m
            except Exception as exc:  # torch missing or file broken -> app still works with heuristics
                _cache["gnn_error"] = str(exc)
    return _cache["gnn"]


def reload_models():
    _cache.clear()


def model_status():
    gnn = load_gnn()
    return {"url_model": (load_url_model() or {}).get("name"), "gnn_model": gnn.kind if gnn else None,
            "gnn_error": _cache.get("gnn_error"), "url_error": _cache.get("url_error")}


# ----------------------------------------------------------------------------- URL
def check_url(url: str, save=True) -> dict:
    """Analyse the TEXT of a URL. The URL is never opened."""
    parts = split_url(url)
    if not parts["host"]:
        raise ValueError("Please enter a valid URL or domain.")
    dom = analyze_domain(url)
    bundle = load_url_model()
    t = time.perf_counter()
    ml_score, explanation, model_name = None, [], "rules only (no trained model found - run training)"
    if bundle:
        ml_score = float(bundle["model"].predict_proba(np.array([feature_vector(url)], dtype=float))[0, 1])
        explanation = explain_url_features(bundle, url)
        model_name = bundle["name"]
    ms = round((time.perf_counter() - t) * 1000, 2)
    score = dom["rule_score"] if ml_score is None else round(0.75 * ml_score + 0.25 * dom["rule_score"], 4)
    result = {"url": url, "normalized": parts["normalized"], "host": parts["host"],
              "registered_domain": parts["registered_domain"], "score": round(score, 4), "ml_score": ml_score,
              "rule_score": dom["rule_score"], "verdict": verdict_for(score), "model": model_name,
              "prediction_ms": ms, "findings": dom["findings"], "feature_contributions": explanation,
              "note": "The URL was analysed as text only. It was NOT opened or contacted."}
    if save:
        db.add_url_check(url, parts["host"], parts["registered_domain"], result["score"], result["verdict"], model_name,
                         {"findings": dom["findings"], "features": explanation})
        if result["verdict"] != "Benign":
            db.add_alert("url", f"{result['verdict']} URL: {parts['registered_domain']}", severity_for(score), result["score"],
                         f"URL scored {result['score']:.2f}. Top reasons: " + "; ".join(f["reason"] for f in dom["findings"][:2]),
                         {"url": url, "findings": dom["findings"], "features": explanation})
    return result


# ----------------------------------------------------------------------------- graph
def _heuristic_graph_score(G) -> float:
    hints = sorted((d.get("hint", 0.0) for _, d in G.nodes(data=True)), reverse=True)
    return float(min(1.0, sum(hints[:4]) / 3.0)) if hints else 0.0


def predict_graph_logit(G) -> float:
    """Raw model score (logit) of one behaviour graph. Uses the trained GNN if available, else a heuristic."""
    gnn = load_gnn()
    if gnn is None or G.number_of_nodes() == 0:
        p = min(max(_heuristic_graph_score(G), 1e-4), 1 - 1e-4)
        return float(np.log(p / (1 - p)))
    import torch
    from core.gnn_models import collate
    x, ei, _ = graph_to_tensors(G)
    gnn.eval()
    with torch.no_grad():
        return float(gnn(collate([(x, ei)]))[0])


def predict_graph(G) -> float:
    """Risk of one behaviour graph (0..1)."""
    return float(1 / (1 + np.exp(-predict_graph_logit(G))))


def analyze_session(session: str, save_alert=True) -> dict:
    events = db.list_events(5000, session)
    traces = db.get_api_traces(session)
    if not events and not traces:
        raise ValueError(f"No events stored for session '{session}'. Collect or load some events first.")
    G = build_graph(events, traces)
    t = time.perf_counter()
    base, top, all_scores = occlusion_importance(predict_graph_logit, G)
    ms = round((time.perf_counter() - t) * 1000, 1)
    score = round(base, 4)
    paths = suspicious_paths(G)
    gnn = load_gnn()
    out = {"session": session, "score": score, "verdict": verdict_for(score),
           "model": f"GNN ({gnn.kind})" if gnn else "heuristic (no GNN trained)",
           "n_nodes": G.number_of_nodes(), "n_edges": G.number_of_edges(), "explain_ms": ms,
           "graph": graph_to_json(G, all_scores), "paths": paths, "evidence": node_evidence(G, top),
           "has_api_trace": bool(traces),
           "node_types": {t: sum(1 for _, d in G.nodes(data=True) if d["ntype"] == t) for t in
                          ["process", "url", "domain", "network", "file", "registry", "api"]}}
    if save_alert and out["verdict"] != "Benign":
        db.add_alert("behaviour", f"{out['verdict']} behaviour in session '{session}'", severity_for(score), score,
                     f"Behaviour graph scored {score:.2f} ({out['n_nodes']} nodes). "
                     + ("Process chain: " + " -> ".join(p["label"] for p in paths[0]) if paths else ""),
                     {"paths": paths, "evidence": out["evidence"], "session": session})
    return out

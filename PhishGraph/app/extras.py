"""New API routes added by the 'new features' update. Registered from app/main.py. No page/template is changed."""
import random

from flask import Blueprint, jsonify, request

import config
from core import crosslayer, service
from core.graph_builder import build_graph
from core.profiling import measure

bp = Blueprint("extras", __name__)


@bp.post("/api/crosslayer/analyze")
def api_crosslayer():
    """{"session": "...", "urls": ["http://..."]}  -> behaviour score, URL links (evidence only) and fused score."""
    body = request.get_json(silent=True) or {}
    urls = body.get("urls") or []
    if not isinstance(urls, list) or len(urls) > 50:
        return jsonify({"error": "'urls' must be a list of at most 50 URLs."}), 400
    try:
        return jsonify(crosslayer.analyze_session_crosslayer(body.get("session", "live"), urls))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@bp.post("/api/profile/run")
def api_profile():
    """{"target": "url" | "graph" | "crosslayer", "repeats": 30} - measures latency and CPU/RAM. Uses built-in examples."""
    from core.synthetic import make_session
    body = request.get_json(silent=True) or {}
    target, repeats = body.get("target", "url"), min(max(int(body.get("repeats", 30)), 1), 200)
    url = "http://secure-login.paypa1-verify.xyz/account/update"
    ev, tr = make_session(1, random.Random(config.RANDOM_SEED), 0)
    if target == "url":
        fn = lambda: service.check_url(url, save=False)  # noqa: E731
    elif target == "graph":
        G = build_graph(ev, tr, [url])
        fn = lambda: service.predict_graph(G)  # noqa: E731
    elif target == "crosslayer":
        fn = lambda: crosslayer.analyze_events(ev, tr, [url])  # noqa: E731
    else:
        return jsonify({"error": "target must be url, graph or crosslayer"}), 400
    return jsonify({"target": target, "note": "measured on built-in example inputs", **measure(fn, repeats)})

"""Features 2 and 4 (new): evidence-gated URL <-> endpoint linking and cross-layer risk fusion.

Feature 4 - wiring URLs into the session graph
    URLs the analyst supplies are added to the behaviour graph (build_graph already supports this).
    A URL is LINKED to an endpoint process only when the stored telemetry gives evidence:
        'opened'  : a url_visit event (browser / proxy telemetry) shows the process opening that exact URL
        'queried' : a dns_query or network_connect event shows the process resolving the URL's host name
    No evidence -> no link. The URL is still reported, but marked 'no endpoint evidence'.

Feature 2 - cross-layer risk fusion
    s_b = behaviour-graph score (0..1), s_u = highest URL score among LINKED URLs (0..1)
    R   = 1 - (1 - s_b) * (1 - LAMBDA * s_u)          (noisy-OR; LAMBDA = how much a linked URL can add)
    If no URL is linked, R = s_b. LAMBDA is a fixed, hand-chosen value (NOT learned) - see the paper's limitations.
"""
import networkx as nx

from core import service
from core.graph_builder import build_graph, graph_to_json
from core.explain import suspicious_paths

LAMBDA = 0.5


def find_links(G):
    """Return [{url_node, url, host, process_node, process, evidence}] for every evidence-backed link."""
    links = []
    for u, d in G.nodes(data=True):
        if d["ntype"] != "url":
            continue
        for p, _, ed in G.in_edges(u, data=True):           # direct evidence: process --opened--> url
            if ed.get("etype") == "opened":
                links.append({"url_node": u, "process_node": p, "evidence": "opened (url_visit event)"})
        for _, dom, ed in G.out_edges(u, data=True):        # url --contains--> domain <--queried-- process
            if ed.get("etype") == "contains":
                for p, _, ed2 in G.in_edges(dom, data=True):
                    if ed2.get("etype") == "queried":
                        links.append({"url_node": u, "process_node": p, "evidence": "queried (DNS / network event)"})
    seen, out = set(), []
    for l in links:
        k = (l["url_node"], l["process_node"], l["evidence"])
        if k in seen:
            continue
        seen.add(k)
        out.append({**l, "url": l["url_node"][4:], "host": G.nodes[l["url_node"]].get("host"),
                    "process": G.nodes[l["process_node"]]["label"]})
    return out


def fuse(behaviour_score: float, linked_url_scores, lam: float = LAMBDA) -> float:
    s_u = max(linked_url_scores, default=0.0)
    return float(1.0 - (1.0 - behaviour_score) * (1.0 - lam * s_u))


def _chain(G, process_node, url_node):
    """Readable chain process -> ... -> url using the undirected shortest path."""
    try:
        p = nx.shortest_path(G.to_undirected(), process_node, url_node)
    except nx.NetworkXNoPath:
        p = [process_node, url_node]
    return [{"id": n, "label": G.nodes[n]["label"], "type": G.nodes[n]["ntype"]} for n in p]


def analyze_events(events, api_traces=None, urls=None) -> dict:
    """Core logic on plain lists (used by the API, the tests and the latency benchmark)."""
    G = build_graph(events, api_traces, urls)
    b = service.predict_graph(G)
    links = find_links(G)
    url_scores = {}
    for n, d in G.nodes(data=True):
        if d["ntype"] == "url":
            url_scores[n] = service.check_url(n[4:], save=False)["score"]
    linked_nodes = {l["url_node"] for l in links}
    for l in links:
        l["url_score"] = url_scores[l["url_node"]]
        l["chain"] = _chain(G, l["process_node"], l["url_node"])
    fused = fuse(b, [url_scores[n] for n in linked_nodes])
    return {"behaviour_score": round(b, 4), "behaviour_verdict": service.verdict_for(b),
            "fused_score": round(fused, 4), "fused_verdict": service.verdict_for(fused), "lambda": LAMBDA,
            "links": links,
            "unlinked_urls": [{"url": n[4:], "url_score": s, "note": "no endpoint evidence of contact"}
                              for n, s in url_scores.items() if n not in linked_nodes],
            "paths": suspicious_paths(G), "n_nodes": G.number_of_nodes(), "n_edges": G.number_of_edges(),
            "graph": graph_to_json(G)}


def analyze_session_crosslayer(session: str, urls=None, save_alert=True) -> dict:
    """Same as service.analyze_session but with user URLs wired in and a fused score. Existing function is untouched."""
    from core import db
    events, traces = db.list_events(5000, session), db.get_api_traces(session)
    if not events and not traces:
        raise ValueError(f"No events stored for session '{session}'. Collect or load some events first.")
    out = analyze_events(events, traces, urls)
    out["session"] = session
    if save_alert and out["links"] and out["fused_verdict"] != "Benign":
        l = out["links"][0]
        db.add_alert("crosslayer", f"{out['fused_verdict']} cross-layer risk in session '{session}'",
                     service.severity_for(out["fused_score"]), out["fused_score"],
                     f"Process '{l['process']}' has endpoint evidence ({l['evidence']}) for URL {l['url']} "
                     f"(URL score {l['url_score']:.2f}); behaviour score {out['behaviour_score']:.2f}, fused {out['fused_score']:.2f}.",
                     {"links": out["links"], "paths": out["paths"], "session": session})
    return out

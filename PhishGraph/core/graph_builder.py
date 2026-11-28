"""Build a heterogeneous behaviour graph with NetworkX and convert it to tensors for the GNN.

Node types : process, url, domain, network, file, registry, api
Edge types : spawned, called, connected_to, resolved_to, queried, created, modified, loaded,
             opened (process -> url), contains (url -> domain), occurred_before (api -> next api)

RULE: an edge is only added when an event or API trace actually supports it.

IMPORTANT DIFFERENCE (read this):
  * Sysmon / Windows event logs record EVENTS (process created, network connection, file created ...).
    They are NOT a complete list of every Windows API call a program makes.
  * API-call traces (function names such as CreateRemoteThread) need a different tool, for example an
    API-monitoring tool in an isolated lab VM, or a public dataset. PhishGraph accepts them through a
    SEPARATE input (JSON), and marks those nodes as coming from 'api_trace'.
"""
import re
from collections import defaultdict

import networkx as nx

from core.domain_analysis import analyze_domain

NODE_TYPES = ["process", "url", "domain", "network", "file", "registry", "api"]
NUM_EXTRA = 3                                   # risk_hint, time_position, is_external
FEATURE_DIM = len(NODE_TYPES) + NUM_EXTRA

LOLBINS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
           "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe"}
OFFICE_OR_BROWSER = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "chrome.exe",
                     "msedge.exe", "firefox.exe", "acrobat.exe", "acrord32.exe"}
SUSPICIOUS_APIS = {
    "virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection",
    "setwindowshookex", "queueuserapc", "cryptencrypt", "cryptacquirecontext", "isdebuggerpresent",
    "adjusttokenprivileges", "openprocess", "ntcreatethreadex", "urldownloadtofile",
    "internetopenurl", "winexec", "shellexecute", "regsetvalueex", "deletefile", "movefileex",
}
RUN_KEY = re.compile(r"\\(run|runonce|winlogon|image file execution options)\\?", re.I)
RISKY_FILE = re.compile(r"(\\temp\\|\\appdata\\|\\programdata\\|\\downloads\\).*\.(exe|dll|ps1|vbs|js|bat|scr)$", re.I)
ENCRYPTED_EXT = re.compile(r"\.(locked|encrypted|enc|crypt|crypted)$", re.I)


def _basename(path: str) -> str:
    return (path or "").replace("/", "\\").split("\\")[-1].lower()


def _hint_process(image: str) -> float:
    return 0.5 if _basename(image) in LOLBINS else 0.0


def _hint_file(path: str) -> float:
    if ENCRYPTED_EXT.search(path or ""):
        return 1.0
    return 0.7 if RISKY_FILE.search(path or "") else 0.0


def build_graph(events, api_traces=None, urls=None) -> nx.MultiDiGraph:
    """events: list of dicts (see docs/DATA_FORMATS.md). api_traces: list of {pid, process, calls:[{ts, api}]}."""
    G = nx.MultiDiGraph()
    pid_to_node = {}

    def add_node(key, ntype, label, hint=0.0, t=0.0, external=0.0, **extra):
        if key not in G:
            G.add_node(key, ntype=ntype, label=label, hint=float(hint), t=float(t),
                       external=float(external), **extra)
        return key

    def add_edge(a, b, etype, t=0.0, **extra):
        if a != b:
            G.add_edge(a, b, etype=etype, t=float(t), **extra)

    def proc_node(pid, image="", ts=0.0, guid=None, cmdline=""):
        key = f"proc:{guid or pid}"
        if key not in G:
            name = _basename(image) or f"pid{pid}"
            add_node(key, "process", name, _hint_process(image), ts, pid=pid, image=image, cmdline=cmdline[:200])
        pid_to_node.setdefault(pid, key)
        return key

    # database rows contain None for unused columns: drop them so .get() defaults work
    events = [{k: v for k, v in e.items() if v is not None} for e in (events or [])]
    events = sorted(events, key=lambda e: float(e.get("ts", 0)))
    t0 = float(events[0]["ts"]) if events else 0.0
    t_span = max((float(events[-1]["ts"]) - t0) if events else 1.0, 1e-6)

    def tpos(ts):
        return (float(ts) - t0) / t_span

    for ev in events:
        typ, ts = ev.get("type"), ev.get("ts", 0)
        p = proc_node(ev.get("pid"), ev.get("image", ""), tpos(ts), ev.get("process_guid"), ev.get("cmdline", ""))
        if typ == "process_create":
            if ev.get("ppid") is not None:
                parent = pid_to_node.get(ev["ppid"]) or proc_node(ev["ppid"], ev.get("parent_image", ""), tpos(ts))
                add_edge(parent, p, "spawned", tpos(ts))
                if _basename(ev.get("parent_image", "")) in OFFICE_OR_BROWSER and _basename(ev.get("image", "")) in LOLBINS:
                    G.nodes[p]["hint"] = 1.0  # office/browser launching a scripting tool
                    G.nodes[p]["note"] = "Started by an Office/browser program"
        elif typ == "network_connect":
            ip, port = ev.get("dest_ip", "?"), ev.get("dest_port", 0)
            n = add_node(f"net:{ip}:{port}", "network", f"{ip}:{port}",
                         0.4 if port not in (80, 443, 53) else 0.0, tpos(ts), 1.0)
            add_edge(p, n, "connected_to", tpos(ts))
            if ev.get("domain"):
                d = _add_domain(G, ev["domain"], tpos(ts), add_node)
                add_edge(d, n, "resolved_to", tpos(ts))
                add_edge(p, d, "queried", tpos(ts))
        elif typ == "dns_query":
            d = _add_domain(G, ev.get("domain", "?"), tpos(ts), add_node)
            add_edge(p, d, "queried", tpos(ts))
        elif typ == "file_create":
            f = add_node(f"file:{ev.get('file')}", "file", _basename(ev.get("file")), _hint_file(ev.get("file")), tpos(ts))
            add_edge(p, f, "created", tpos(ts))
        elif typ == "image_load":
            f = add_node(f"dll:{ev.get('file')}", "file", _basename(ev.get("file")), 0.0, tpos(ts))
            add_edge(p, f, "loaded", tpos(ts))
        elif typ == "registry_set":
            key = ev.get("registry_key", "?")
            r = add_node(f"reg:{key}", "registry", key.split("\\")[-1][:30] or key[:30],
                         1.0 if RUN_KEY.search(key) else 0.1, tpos(ts), full_key=key)
            add_edge(p, r, "modified", tpos(ts))
        elif typ == "url_visit":
            u = _add_url(G, ev.get("url", "?"), tpos(ts), add_node)
            add_edge(p, u, "opened", tpos(ts))
            d = _add_domain(G, G.nodes[u]["host"], tpos(ts), add_node)
            add_edge(u, d, "contains", tpos(ts))

    for u in urls or []:  # URLs supplied separately by the user (no process link unless an event exists)
        un = _add_url(G, u, 0.0, add_node)
        dn = _add_domain(G, G.nodes[un]["host"], 0.0, add_node)
        add_edge(un, dn, "contains", 0.0)

    for tr in api_traces or []:
        calls = sorted(tr.get("calls", []), key=lambda c: float(c.get("ts", 0)))
        p = pid_to_node.get(tr.get("pid")) or proc_node(tr.get("pid"), tr.get("process", ""), 0.0)
        prev, n_calls = None, len(calls)
        for i, c in enumerate(calls):
            name = c.get("api", "?")
            # one node per (process, api name); order is kept with 'occurred_before' edges
            a = add_node(f"api:{p}:{name.lower()}", "api", name,
                         1.0 if name.lower().rstrip("aw") in SUSPICIOUS_APIS or name.lower() in SUSPICIOUS_APIS else 0.0,
                         i / max(n_calls - 1, 1), source="api_trace")
            add_edge(p, a, "called", i / max(n_calls - 1, 1))
            if prev and prev != a:
                add_edge(prev, a, "occurred_before", i / max(n_calls - 1, 1))
            prev = a
    return G


def _add_domain(G, domain, t, add_node):
    domain = (domain or "?").lower()
    key = f"dom:{domain}"
    if key not in G:
        info = analyze_domain(domain)
        add_node(key, "domain", domain, info["rule_score"], t, 1.0, reasons=[f["reason"] for f in info["findings"] if f["code"] not in ("NO_HTTPS", "LONG_URL", "PORT")])
    return key


def _add_url(G, url, t, add_node):
    from core.url_features import split_url
    parts = split_url(url)
    key = f"url:{parts['normalized']}"
    if key not in G:
        info = analyze_domain(url)
        add_node(key, "url", parts["normalized"][:60], info["rule_score"], t, 1.0,
                 host=parts["host"], reasons=[f["reason"] for f in info["findings"]])
    return key


def graph_to_tensors(G):
    """Return (x, edge_index, node_keys). Needs torch."""
    import torch
    keys = list(G.nodes)
    index = {k: i for i, k in enumerate(keys)}
    x = torch.zeros(max(len(keys), 1), FEATURE_DIM)
    for k, i in index.items():
        d = G.nodes[k]
        x[i, NODE_TYPES.index(d["ntype"])] = 1.0
        x[i, len(NODE_TYPES)] = d.get("hint", 0.0)
        x[i, len(NODE_TYPES) + 1] = d.get("t", 0.0)
        x[i, len(NODE_TYPES) + 2] = d.get("external", 0.0)
    src = [index[a] for a, b in G.edges()]
    dst = [index[b] for a, b in G.edges()]
    edge_index = torch.tensor([src, dst], dtype=torch.long) if src else torch.zeros(2, 0, dtype=torch.long)
    return x, edge_index, keys


def graph_summary_features(G) -> list:
    """Simple counts used by the NON-graph baseline (Random Forest) so the comparison is fair."""
    counts = defaultdict(int)
    for _, d in G.nodes(data=True):
        counts[d["ntype"]] += 1
    hints = [d.get("hint", 0.0) for _, d in G.nodes(data=True)]
    etypes = defaultdict(int)
    for _, _, d in G.edges(data=True):
        etypes[d["etype"]] += 1
    return ([counts[t] for t in NODE_TYPES] + [sum(1 for h in hints if h >= 0.9), sum(hints), max(hints, default=0.0),
            G.number_of_edges(), etypes["spawned"], etypes["connected_to"], etypes["occurred_before"]])


SUMMARY_FEATURE_NAMES = [f"count_{t}" for t in NODE_TYPES] + [
    "num_high_risk_nodes", "sum_risk_hints", "max_risk_hint", "num_edges", "num_spawned_edges",
    "num_connected_edges", "num_order_edges"]


def graph_to_json(G, node_scores=None) -> dict:
    """Convert to a simple JSON structure for the browser graph viewer."""
    nodes = []
    for k, d in G.nodes(data=True):
        nodes.append({"id": k, "label": d["label"], "type": d["ntype"], "hint": round(d.get("hint", 0.0), 2),
                      "reasons": d.get("reasons", []), "note": d.get("note", ""),
                      "importance": round(float((node_scores or {}).get(k, 0.0)), 4)})
    edges = [{"source": a, "target": b, "type": d["etype"]} for a, b, d in G.edges(data=True)]
    return {"nodes": nodes, "edges": edges}

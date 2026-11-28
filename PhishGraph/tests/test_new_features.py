"""Tests for the four features added in the 'new features' update (existing tests are unchanged)."""
import json
from pathlib import Path

import pytest

from core import crosslayer
from core.profiling import measure

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "sample"
BAD = "http://secure-login.paypa1-verify.xyz/account/update"
OTHER = "https://www.example.org/about"


def _events(domain="secure-login.paypa1-verify.xyz", typ="dns_query"):
    return [{"ts": 1, "type": "process_create", "pid": 10, "ppid": 1, "image": "C:\\Windows\\System32\\cmd.exe",
             "parent_image": "C:\\Windows\\explorer.exe"},
            {"ts": 2, "type": typ, "pid": 10, "image": "C:\\Windows\\System32\\cmd.exe", "domain": domain}]


# ---- feature 1: profiling
def test_measure_reports_latency_cpu_memory():
    r = measure(lambda: sum(range(1000)), repeats=5, warmup=1)
    assert r["repeats"] == 5 and r["latency_ms"]["p95"] >= r["latency_ms"]["min"] >= 0
    assert {"rss_before", "rss_after", "python_peak_one_run"} <= set(r["memory_mb"])


def test_profile_endpoint(temp_db):
    from app.main import app
    c = app.test_client()
    for target in ("url", "graph", "crosslayer"):
        r = c.post("/api/profile/run", json={"target": target, "repeats": 3})
        assert r.status_code == 200 and r.get_json()["latency_ms"]["median"] >= 0
    assert c.post("/api/profile/run", json={"target": "nope"}).status_code == 400


# ---- feature 4: evidence-gated URL linking
def test_url_linked_only_with_dns_evidence():
    out = crosslayer.analyze_events(_events(), None, [BAD, OTHER])
    assert len(out["links"]) == 1
    assert out["links"][0]["process"] == "cmd.exe" and out["links"][0]["evidence"].startswith("queried")
    assert len(out["unlinked_urls"]) == 1 and "example.org" in out["unlinked_urls"][0]["url"]


def test_no_telemetry_no_link():
    ev = _events(domain="harmless.example.org")
    out = crosslayer.analyze_events(ev, None, [BAD])
    assert out["links"] == [] and len(out["unlinked_urls"]) == 1


def test_url_visit_event_gives_direct_link():
    ev = _events(typ="url_visit")
    ev[1]["url"] = BAD
    out = crosslayer.analyze_events(ev, None, None)
    assert out["links"] and out["links"][0]["evidence"].startswith("opened")


# ---- feature 2: fusion
def test_fusion_math():
    assert crosslayer.fuse(0.3, []) == pytest.approx(0.3)                      # no link -> behaviour only
    assert crosslayer.fuse(0.3, [0.8]) == pytest.approx(1 - 0.7 * (1 - 0.5 * 0.8))
    assert crosslayer.fuse(0.3, [0.8]) > 0.3 and crosslayer.fuse(1.0, [0.9]) == pytest.approx(1.0)


def test_fused_never_below_behaviour_and_unlinked_url_ignored():
    linked = crosslayer.analyze_events(_events(), None, [BAD])
    unlinked = crosslayer.analyze_events(_events("other.example.org"), None, [BAD])
    assert linked["fused_score"] >= linked["behaviour_score"]
    assert unlinked["fused_score"] == unlinked["behaviour_score"]


def test_crosslayer_api_and_alert(temp_db):
    from app.main import app
    c = app.test_client()
    s = json.loads((SAMPLE / "session_suspicious.json").read_text())
    c.post("/api/monitor/load-sample", json={"which": "suspicious"})
    r = c.post("/api/crosslayer/analyze", json={"session": s["session"], "urls": [BAD]})
    j = r.get_json()
    assert r.status_code == 200 and j["fused_score"] >= j["behaviour_score"] and "graph" in j
    assert c.post("/api/crosslayer/analyze", json={"session": "missing"}).status_code == 400
    assert c.post("/api/crosslayer/analyze", json={"session": "x", "urls": "bad"}).status_code == 400


# ---- feature 3: relational GNN
def _small_graph():
    from core.graph_builder import build_graph
    ev = _events()
    ev.append({"ts": 3, "type": "file_create", "pid": 10, "image": "C:\\Windows\\System32\\cmd.exe",
               "file": "C:\\Users\\x\\AppData\\Local\\Temp\\a.exe"})
    return build_graph(ev, None, [BAD])


def test_relational_tensors_match_original_and_have_types():
    from core.graph_builder import graph_to_tensors
    from core.rgnn import EDGE_TYPES, graph_to_relational_tensors
    G = _small_graph()
    x, ei, et, _ = graph_to_relational_tensors(G)
    x0, ei0, _ = graph_to_tensors(G)
    assert x.equal(x0) and ei.equal(ei0) and et.shape[0] == ei.shape[1] and int(et.max()) < len(EDGE_TYPES)


def test_rgcn_forward_and_edge_types_matter():
    import torch
    from core.rgnn import RelationalGraphClassifier, collate_relational, graph_to_relational_tensors
    torch.manual_seed(0)
    x, ei, et, _ = graph_to_relational_tensors(_small_graph())
    m = RelationalGraphClassifier(x.shape[1]).eval()
    g, e = collate_relational([(x, ei, et), (x, ei, et)])
    out = m(g, e)
    assert out.shape == (2,) and torch.isfinite(out).all() and torch.allclose(out[0], out[1], atol=1e-5)
    shuffled = (et + 1) % 11                      # same graph, different edge labels -> different output
    assert not torch.allclose(m(g, torch.cat([shuffled, shuffled])), out, atol=1e-6)


def test_rgcn_gradients_reach_relation_weights():
    import torch
    from core.rgnn import RelationalGraphClassifier, collate_relational, graph_to_relational_tensors
    x, ei, et, _ = graph_to_relational_tensors(_small_graph())
    m = RelationalGraphClassifier(x.shape[1])
    g, e = collate_relational([(x, ei, et)])
    m(g, e).sum().backward()
    used = {int(t) for t in et}
    assert any(m.layers[0].rel[r].weight.grad is not None and m.layers[0].rel[r].weight.grad.abs().sum() > 0 for r in used)


def test_rgcn_training_smoke(monkeypatch, tmp_path):
    import sys
    from training import train_rgcn
    monkeypatch.setattr(train_rgcn, "MODEL_DIR", tmp_path)
    monkeypatch.setattr(sys, "argv", ["x", "--n", "60", "--epochs", "3"])
    train_rgcn.main()
    assert (tmp_path / "rgcn.pt").exists() and (tmp_path / "rgcn_metrics.json").exists()

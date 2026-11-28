import random

import pytest

from core.graph_builder import NODE_TYPES, build_graph, graph_summary_features
from core.synthetic import make_session


def test_graph_has_expected_node_types_for_suspicious_session():
    ev, tr = make_session(1, random.Random(3), 1)
    G = build_graph(ev, tr)
    types = {d["ntype"] for _, d in G.nodes(data=True)}
    assert {"process", "network", "domain", "api"} <= types
    assert types <= set(NODE_TYPES)


def test_edges_only_between_existing_nodes():
    ev, tr = make_session(0, random.Random(4), 1)
    G = build_graph(ev, tr)
    for a, b in G.edges():
        assert a in G and b in G


def test_api_trace_is_separate_input_and_marked():
    G = build_graph([], [{"pid": 7, "process": "x.exe", "calls": [{"ts": 1, "api": "CreateRemoteThread"}, {"ts": 2, "api": "ReadFile"}]}])
    apis = [d for _, d in G.nodes(data=True) if d["ntype"] == "api"]
    assert len(apis) == 2 and all(a["source"] == "api_trace" for a in apis)
    assert any(a["hint"] == 1.0 for a in apis)


def test_summary_features_length():
    ev, tr = make_session(1, random.Random(5), 1)
    assert len(graph_summary_features(build_graph(ev, tr))) == 14


@pytest.mark.parametrize("kind", ["gcn", "graphsage", "gat"])
def test_gnn_forward(kind):
    torch = pytest.importorskip("torch")
    from core.gnn_models import GraphClassifier, collate
    from core.graph_builder import FEATURE_DIM, graph_to_tensors
    gs = []
    for i in range(3):
        ev, tr = make_session(i % 2, random.Random(i), i)
        x, ei, _ = graph_to_tensors(build_graph(ev, tr))
        gs.append((x, ei))
    out = GraphClassifier(kind, FEATURE_DIM)(collate(gs))
    assert out.shape == (3,) and torch.isfinite(out).all()

"""Step 3: train the graph models and compare them with non-graph baselines on the SAME split.

Run:  python -m training.train_graph_models                 (uses SYNTHETIC behaviour sessions)
      python -m training.train_graph_models --real-file data/raw/behaviour_sessions.jsonl   (your own lab data)

Models compared: Logistic Regression, Random Forest, XGBoost (on graph summary counts),
                 GCN, GraphSAGE, GAT (on the graphs themselves).
Writes models/gnn_<kind>.pt, models/gnn_best.json, models/graph_metrics.json
"""
import argparse
import json
import random
import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import MODEL_DIR, RANDOM_SEED  # noqa: E402
from core.gnn_models import GraphClassifier, collate  # noqa: E402
from core.graph_builder import (FEATURE_DIM, build_graph, graph_summary_features, graph_to_tensors)  # noqa: E402
from core.synthetic import make_session  # noqa: E402
from training.common import Timer, compute_metrics, now_iso, save_json  # noqa: E402


def load_sessions(args):
    sessions = []
    if args.real_file:
        for line in Path(args.real_file).read_text(encoding="utf-8").splitlines():
            if line.strip():
                s = json.loads(line)
                sessions.append((s["label"], s["events"], s.get("api_traces", [])))
        return sessions, "real"
    rng = random.Random(RANDOM_SEED)
    for i in range(args.n):
        label = i % 2
        ev, tr = make_session(label, rng, i)
        sessions.append((label, ev, tr))
    return sessions, "synthetic"


def batches(items, size, shuffle, rng):
    idx = list(range(len(items)))
    if shuffle:
        rng.shuffle(idx)
    for i in range(0, len(idx), size):
        yield idx[i:i + size]


def run_gnn(kind, G_tr, y_tr, G_va, y_va, G_te, y_te, epochs, seed):
    torch.manual_seed(seed)
    rng = random.Random(seed)
    model = GraphClassifier(kind, FEATURE_DIM, d_hidden=32, n_layers=2)
    opt = torch.optim.Adam(model.parameters(), lr=0.01, weight_decay=1e-4)
    best_state, best_val, patience = None, 1e9, 0
    y_tr_t = torch.tensor(y_tr, dtype=torch.float)
    for ep in range(epochs):
        model.train()
        for b in batches(G_tr, 32, True, rng):
            opt.zero_grad()
            loss = F.binary_cross_entropy_with_logits(model(collate([G_tr[i] for i in b])), y_tr_t[b])
            loss.backward()
            opt.step()
        model.eval()
        with torch.no_grad():
            vl = F.binary_cross_entropy_with_logits(model(collate(G_va)), torch.tensor(y_va, dtype=torch.float)).item()
        if vl < best_val - 1e-4:
            best_val, patience = vl, 0
            best_state = {k: v.clone() for k, v in model.state_dict().items()}
        else:
            patience += 1
            if patience >= 12:
                break
    model.load_state_dict(best_state)
    with Timer() as t:
        p_te = model.predict_proba(G_te)
    p_va = model.predict_proba(G_va)
    return model, p_va, p_te, t.seconds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=800, help="number of synthetic sessions")
    ap.add_argument("--epochs", type=int, default=60)
    ap.add_argument("--real-file", type=str, default=None)
    args = ap.parse_args()

    sessions, source = load_sessions(args)
    print(f"{len(sessions)} sessions, data_source={source}")
    graphs = [build_graph(ev, tr) for _, ev, tr in sessions]
    labels = np.array([s[0] for s in sessions])
    tensors = [graph_to_tensors(g)[:2] for g in graphs]
    summ = np.array([graph_summary_features(g) for g in graphs], dtype=float)

    # same split for every model: 70 / 15 / 15, shuffled with a fixed seed.
    # (For real data you should split by malware family / date instead - see README.)
    idx = np.arange(len(labels))
    np.random.RandomState(RANDOM_SEED).shuffle(idx)
    n = len(idx)
    tr, va, te = idx[:int(.7 * n)], idx[int(.7 * n):int(.85 * n)], idx[int(.85 * n):]
    pick = lambda arr, ids: [arr[i] for i in ids]  # noqa: E731

    results, models_out = {}, {}
    base = {
        "Logistic Regression (graph counts)": make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000)),
        "Random Forest (graph counts)": RandomForestClassifier(n_estimators=200, random_state=RANDOM_SEED),
        "XGBoost (graph counts)": XGBClassifier(n_estimators=150, max_depth=4, eval_metric="logloss", random_state=RANDOM_SEED, n_jobs=1),
    }
    for name, m in base.items():
        m.fit(summ[tr], labels[tr])
        with Timer() as t:
            p = m.predict_proba(summ[te])[:, 1]
        r = compute_metrics(labels[te], p)
        r["val_f1"] = compute_metrics(labels[va], m.predict_proba(summ[va])[:, 1])["f1"]
        r["predict_ms_per_graph"] = round(1000 * t.seconds / len(te), 4)
        results[name] = r
        print(f"{name:38s} F1={r['f1']} AUC={r['roc_auc']} FPR={r['false_positive_rate']}")

    best_kind, best_val = None, -1
    for kind, title in [("gcn", "GCN"), ("graphsage", "GraphSAGE"), ("gat", "GAT")]:
        model, p_va, p_te, secs = run_gnn(kind, pick(tensors, tr), labels[tr], pick(tensors, va), labels[va],
                                          pick(tensors, te), labels[te], args.epochs, RANDOM_SEED)
        r = compute_metrics(labels[te], p_te)
        r["val_f1"] = compute_metrics(labels[va], p_va)["f1"]
        r["predict_ms_per_graph"] = round(1000 * secs / len(te), 4)
        results[title] = r
        MODEL_DIR.mkdir(exist_ok=True)
        torch.save({"state": model.state_dict(), "kind": kind, "d_in": FEATURE_DIM, "d_hidden": 32, "n_layers": 2},
                   MODEL_DIR / f"gnn_{kind}.pt")
        print(f"{title:38s} F1={r['f1']} AUC={r['roc_auc']} FPR={r['false_positive_rate']}")
        if r["val_f1"] > best_val:
            best_kind, best_val = kind, r["val_f1"]

    save_json(MODEL_DIR / "gnn_best.json", {"kind": best_kind, "file": f"gnn_{best_kind}.pt"})
    save_json(MODEL_DIR / "graph_metrics.json", {
        "trained_at": now_iso(), "data_source": source,
        "dataset_note": ("SYNTHETIC behaviour sessions invented by a script. These numbers only prove the pipeline runs; "
                         "they are NOT real-world performance." if source == "synthetic" else "Your lab / public dataset."),
        "split_method": "random 70/15/15 with fixed seed (use family/time-based split for real data)",
        "n_train": len(tr), "n_val": len(va), "n_test": len(te), "best_gnn_by_validation_f1": best_kind,
        "models": results})
    print("Best GNN by validation F1:", best_kind)


if __name__ == "__main__":
    main()

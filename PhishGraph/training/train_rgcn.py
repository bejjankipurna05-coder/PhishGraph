"""Feature 3 (new): train the edge-type-aware R-GCN and compare it with the original GCN on the SAME split.

Run:  python -m training.train_rgcn                                  (synthetic sessions - pipeline check only)
      python -m training.train_rgcn --real-file data/raw/behaviour_sessions.jsonl
      python -m training.train_rgcn --no-hint                         (ablation: hide the hand-made risk-hint feature)

Writes models/rgcn.pt and models/rgcn_metrics.json. Does NOT touch gnn_best.json or the existing models.
"""
import argparse
import random
import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import MODEL_DIR, RANDOM_SEED  # noqa: E402
from core.graph_builder import FEATURE_DIM, NODE_TYPES, build_graph  # noqa: E402
from core.rgnn import RelationalGraphClassifier, collate_relational, graph_to_relational_tensors  # noqa: E402
from training.common import Timer, compute_metrics, now_iso, save_json  # noqa: E402
from training.train_graph_models import batches, load_sessions, run_gnn  # noqa: E402

HINT_COL = len(NODE_TYPES)   # column of the hand-made risk_hint feature


def run_rgcn(tr, y_tr, va, y_va, te, epochs, seed):
    torch.manual_seed(seed)
    rng = random.Random(seed)
    model = RelationalGraphClassifier(FEATURE_DIM, d_hidden=32, n_layers=2)
    opt = torch.optim.Adam(model.parameters(), lr=0.01, weight_decay=1e-4)
    y_tr_t, y_va_t = torch.tensor(y_tr, dtype=torch.float), torch.tensor(y_va, dtype=torch.float)
    best_state, best_val, patience = None, 1e9, 0
    for _ in range(epochs):
        model.train()
        for b in batches(tr, 32, True, rng):
            opt.zero_grad()
            g, et = collate_relational([tr[i] for i in b])
            F.binary_cross_entropy_with_logits(model(g, et), y_tr_t[b]).backward()
            opt.step()
        model.eval()
        with torch.no_grad():
            g, et = collate_relational(va)
            vl = F.binary_cross_entropy_with_logits(model(g, et), y_va_t).item()
        if vl < best_val - 1e-4:
            best_val, patience, best_state = vl, 0, {k: v.clone() for k, v in model.state_dict().items()}
        else:
            patience += 1
            if patience >= 12:
                break
    model.load_state_dict(best_state)
    with Timer() as t:
        p_te = model.predict_proba(te)
    return model, model.predict_proba(va), p_te, t.seconds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=800)
    ap.add_argument("--epochs", type=int, default=60)
    ap.add_argument("--real-file", type=str, default=None)
    ap.add_argument("--no-hint", action="store_true", help="ablation: zero the hand-made risk-hint column")
    args = ap.parse_args()

    sessions, source = load_sessions(args)
    graphs = [build_graph(ev, tr) for _, ev, tr in sessions]
    labels = np.array([s[0] for s in sessions])
    data = [graph_to_relational_tensors(g)[:3] for g in graphs]
    if args.no_hint:
        for x, _, _ in data:
            x[:, HINT_COL] = 0.0
    idx = np.arange(len(labels))
    np.random.RandomState(RANDOM_SEED).shuffle(idx)      # same split recipe as train_graph_models.py
    n = len(idx)
    tr, va, te = idx[:int(.7 * n)], idx[int(.7 * n):int(.85 * n)], idx[int(.85 * n):]
    pick = lambda arr, ids: [arr[i] for i in ids]  # noqa: E731

    model, p_va, p_te, secs = run_rgcn(pick(data, tr), labels[tr], pick(data, va), labels[va], pick(data, te),
                                       args.epochs, RANDOM_SEED)
    r = compute_metrics(labels[te], p_te)
    r["val_f1"] = compute_metrics(labels[va], p_va)["f1"]
    r["predict_ms_per_graph"] = round(1000 * secs / len(te), 4)

    plain = [d[:2] for d in data]
    _, pg_va, pg_te, gsecs = run_gnn("gcn", pick(plain, tr), labels[tr], pick(plain, va), labels[va],
                                     pick(plain, te), labels[te], args.epochs, RANDOM_SEED)
    g = compute_metrics(labels[te], pg_te)
    g["val_f1"] = compute_metrics(labels[va], pg_va)["f1"]
    g["predict_ms_per_graph"] = round(1000 * gsecs / len(te), 4)

    MODEL_DIR.mkdir(exist_ok=True)
    torch.save({"state": model.state_dict(), "d_in": FEATURE_DIM, "d_hidden": 32, "n_layers": 2,
                "hint_removed": args.no_hint}, MODEL_DIR / "rgcn.pt")
    save_json(MODEL_DIR / "rgcn_metrics.json", {
        "trained_at": now_iso(), "data_source": source, "hint_feature_removed": args.no_hint,
        "dataset_note": ("SYNTHETIC sessions: only proves the pipeline runs, NOT real-world performance."
                         if source == "synthetic" else "Your lab / public dataset."),
        "split_method": "random 70/15/15 with fixed seed (use family/time-based split for real data)",
        "n_train": len(tr), "n_val": len(va), "n_test": len(te),
        "models": {"R-GCN (edge-type-aware)": r, "GCN (original, edge-type-blind)": g}})
    print(f"R-GCN  F1={r['f1']} AUC={r['roc_auc']} FPR={r['false_positive_rate']}")
    print(f"GCN    F1={g['f1']} AUC={g['roc_auc']} FPR={g['false_positive_rate']}")


if __name__ == "__main__":
    main()

# New features (update 2)

Four features were added. Existing features, pages and the UI were **not changed**. The only existing file touched is
`app/main.py` (3 lines that register the new API routes). Everything else is a new file.

| # | Feature | New files | How to use |
|---|---------|-----------|------------|
| 1 | Resource and latency measurement | `core/profiling.py`, `training/benchmark_latency.py` | `python -m training.benchmark_latency` -> `models/latency_report.json`; or `POST /api/profile/run` |
| 2 | Cross-layer risk fusion | `core/crosslayer.py` | `POST /api/crosslayer/analyze` |
| 3 | Edge-type-aware (relational) GNN | `core/rgnn.py`, `training/train_rgcn.py` | `python -m training.train_rgcn` (add `--no-hint` for the ablation) |
| 4 | User URLs wired into the session graph, evidence-gated | `core/crosslayer.py`, `app/extras.py` | same endpoint as feature 2 |

Tests: `tests/test_new_features.py` (12 new tests). Whole suite: `python -m pytest` -> 31 tests.

## API examples
```
POST /api/crosslayer/analyze   {"session": "sample_suspicious", "urls": ["http://secure-login.paypa1-verify.xyz/account/update"]}
POST /api/profile/run          {"target": "url" | "graph" | "crosslayer", "repeats": 30}
```

## Rules the new code follows
* A URL is linked to a process ONLY if an event proves it (a `url_visit` event, or a DNS/network event for the URL's host).
* Fusion: `R = 1 - (1 - s_b)(1 - 0.5 * s_u)`, where `s_u` is the highest score among LINKED URLs. With no link, `R = s_b`.
  The 0.5 is a fixed, hand-chosen value. It is not learned and is not validated on real data.
* The R-GCN script writes only `models/rgcn.pt` and `models/rgcn_metrics.json`. It does not touch `gnn_best.json`.

## Honest limits
* The R-GCN is trained and compared only by the script. The dashboard still uses the original best GNN.
* Latency of graph scoring is only meaningful AFTER you train the GNN. Without a trained model the heuristic fallback runs
  and is much faster. CPU/RAM numbers from a virtual machine can be unreliable; measure on the target Windows PC.
* All numbers from the synthetic generator prove the pipeline runs. They are not real-world results.

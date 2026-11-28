# Implementation plan and literature mapping

| Gap found in your literature review | What PhishGraph does | Status |
|---|---|---|
| URL and endpoint views are separate | One graph with URL, Domain, Process, Network, File, Registry, API nodes | Implemented (linking inside a session; real click-to-process linking is future work) |
| Leakage from random splits | URL split grouped by registered domain; graph demo uses a seeded random split | URL: implemented. Family/time split for real data: future |
| False positives matter | FPR, precision, recall, PR-AUC reported; alerts can be marked false positive | Implemented |
| Explainability | Feature "what-if" for URLs, node-removal importance for graphs, readable chains | Implemented |
| Sysmon is not an API trace | Separate API-trace input; nodes tagged `api_trace` | Implemented |
| Temporal behaviour | Time position feature + occurred_before edges | Basic only |
| Model comparison | LR, RF, XGBoost vs GCN, GraphSAGE, GAT on the same split | Implemented (demo data) |
| Drift, evasion robustness, privacy | Command lines redacted by default; rest is future work | Partly |

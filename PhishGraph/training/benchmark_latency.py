"""Feature 1 (new): measure detection latency and resource use on YOUR machine.

Run:  python -m training.benchmark_latency            (writes models/latency_report.json)
      python -m training.benchmark_latency --repeats 100

Measures: URL check, behaviour-graph scoring (build graph + model), and the cross-layer analysis.
Copy the numbers into the paper's 'Detection latency' and 'Resource utilization' tables.
"""
import argparse
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from config import MODEL_DIR, RANDOM_SEED  # noqa: E402
from core import service  # noqa: E402
from core.graph_builder import build_graph  # noqa: E402
from core.profiling import measure  # noqa: E402
from core.synthetic import make_session  # noqa: E402
from training.common import now_iso, save_json  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeats", type=int, default=50)
    args = ap.parse_args()
    ev, tr = make_session(1, random.Random(RANDOM_SEED), 0)
    url = "http://secure-login.paypa1-verify.xyz/account/update"
    G = build_graph(ev, tr, [url])

    report = {"measured_at": now_iso(), "models": service.model_status(),
              "input_note": "one synthetic malicious-style session (%d events, %d nodes) and one example URL; "
                            "re-run with your own sessions for paper numbers" % (len(ev), G.number_of_nodes()),
              "url_check": measure(lambda: service.check_url(url, save=False), args.repeats),
              "graph_build": measure(lambda: build_graph(ev, tr, [url]), args.repeats),
              "graph_score": measure(lambda: service.predict_graph(G), args.repeats)}
    from core import crosslayer
    report["crosslayer_analysis"] = measure(lambda: crosslayer.analyze_events(ev, tr, [url]), args.repeats)
    save_json(MODEL_DIR / "latency_report.json", report)
    for k in ("url_check", "graph_build", "graph_score", "crosslayer_analysis"):
        print(f"{k:22s} median {report[k]['latency_ms']['median']} ms   p95 {report[k]['latency_ms']['p95']} ms")
    print("Saved models/latency_report.json")


if __name__ == "__main__":
    main()

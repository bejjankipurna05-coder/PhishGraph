"""PhishGraph web server (Flask). Run with:  python run.py   then open http://127.0.0.1:5000

Local only: the server listens on 127.0.0.1, so only YOUR computer can open the dashboard.
"""
import json
import sys
from pathlib import Path

from flask import Flask, jsonify, render_template, request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import config  # noqa: E402
from core import db, monitor, service  # noqa: E402

app = Flask(__name__)
SAMPLE = config.SAMPLE_DIR


def _json_file(path):
    p = Path(path)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


@app.context_processor
def inject_globals():
    return {"models": service.model_status()}


# ------------------------------------------------------------------ pages
@app.route("/")
def home():
    return render_template("home.html", page="home", counts=db.counts(), alerts=db.list_alerts(5))


@app.route("/url")
def url_page():
    examples = [l for l in (SAMPLE / "urls_to_try.txt").read_text().splitlines() if l and not l.startswith("#")][:8] \
        if (SAMPLE / "urls_to_try.txt").exists() else []
    return render_template("url.html", page="url", examples=examples)


@app.route("/domain")
def domain_page():
    return render_template("domain.html", page="domain")


@app.route("/monitor")
def monitor_page():
    return render_template("monitor.html", page="monitor", env=monitor.environment_status())


@app.route("/graph")
def graph_page():
    return render_template("graph.html", page="graph")


@app.route("/alerts")
def alerts_page():
    return render_template("alerts.html", page="alerts")


@app.route("/performance")
def performance_page():
    return render_template("performance.html", page="performance")


@app.route("/about")
def about_page():
    return render_template("about.html", page="about")


# ------------------------------------------------------------------ API
@app.post("/api/url/check")
def api_url_check():
    url = (request.get_json(silent=True) or {}).get("url", "")
    try:
        return jsonify(service.check_url(url))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.get("/api/url/history")
def api_url_history():
    return jsonify(db.list_url_checks(100))


@app.post("/api/domain/analyze")
def api_domain():
    from core.domain_analysis import analyze_domain
    text = (request.get_json(silent=True) or {}).get("domain", "").strip()
    if not text:
        return jsonify({"error": "Please enter a domain or URL."}), 400
    return jsonify(analyze_domain(text))


@app.get("/api/monitor/status")
def api_monitor_status():
    return jsonify({"env": monitor.environment_status(), "sessions": db.sessions(), "counts": db.counts()})


@app.post("/api/monitor/collect")
def api_monitor_collect():
    """Take ONE read-only snapshot. Nothing runs in the background."""
    body = request.get_json(silent=True) or {}
    source = body.get("source", "psutil")
    session = body.get("session") or "live"
    if source == "sysmon":
        events, msg = monitor.read_sysmon(int(body.get("max_events", 300)), session)
    else:
        events, msg = monitor.collect_processes(session=session)
        c_events, c_msg = monitor.collect_connections(session=session)
        events += c_events
        msg += " " + c_msg
    if events:
        db.add_events(events, session)
    return jsonify({"added": len(events), "message": msg, "session": session})


@app.post("/api/monitor/load-sample")
def api_load_sample():
    which = (request.get_json(silent=True) or {}).get("which", "suspicious")
    data = _json_file(SAMPLE / f"session_{which}.json")
    if not data:
        return jsonify({"error": "Sample file not found"}), 404
    db.clear_session(data["session"])
    db.add_events(data["events"], data["session"])
    for tr in data["api_traces"]:
        db.add_api_trace(data["session"], tr)
    return jsonify({"session": data["session"], "events": len(data["events"]), "api_traces": len(data["api_traces"])})


@app.post("/api/monitor/api-trace")
def api_upload_trace():
    """Separate input for API-call traces: {"session": "...", "traces": [{"pid":1,"process":"x.exe","calls":[{"ts":1,"api":"CreateFileW"}]}]}"""
    body = request.get_json(silent=True) or {}
    traces, session = body.get("traces", []), body.get("session", "live")
    for tr in traces:
        if not isinstance(tr, dict) or "calls" not in tr or "pid" not in tr:
            return jsonify({"error": "Each trace needs 'pid' and 'calls' (list of {ts, api})."}), 400
    for tr in traces:
        db.add_api_trace(session, tr)
    return jsonify({"added": len(traces), "session": session})


@app.get("/api/monitor/events")
def api_events():
    return jsonify(db.list_events(300, request.args.get("session")))


@app.get("/api/monitor/suspicious")
def api_suspicious_processes():
    """Quick rule view of the stored events: scripting tools, odd ports, Temp executables."""
    from core.graph_builder import LOLBINS, OFFICE_OR_BROWSER, _basename, _hint_file
    rows = []
    for e in db.list_events(2000, request.args.get("session")):
        why = []
        if e["type"] == "process_create" and _basename(e["image"]) in LOLBINS:
            why.append("Scripting/admin tool started")
            if _basename(e["parent_image"]) in OFFICE_OR_BROWSER:
                why.append("started by an Office/browser program")
        if e["type"] == "network_connect" and e["dest_port"] not in (80, 443, 53, None):
            why.append(f"outbound connection to port {e['dest_port']}")
        if e["type"] == "file_create" and _hint_file(e["file"] or "") > 0:
            why.append("risky file written")
        if e["type"] == "registry_set" and "\\run" in (e["registry_key"] or "").lower():
            why.append("start-up (Run) registry key changed")
        if why:
            rows.append({**e, "why": "; ".join(why)})
    return jsonify(rows[:200])


@app.post("/api/graph/analyze")
def api_graph_analyze():
    session = (request.get_json(silent=True) or {}).get("session", "live")
    try:
        return jsonify(service.analyze_session(session))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


@app.get("/api/alerts")
def api_alerts():
    return jsonify(db.list_alerts(200))


@app.post("/api/alerts/<int:alert_id>/status")
def api_alert_status(alert_id):
    status = (request.get_json(silent=True) or {}).get("status", "reviewed")
    if status not in ("new", "reviewed", "false_positive"):
        return jsonify({"error": "bad status"}), 400
    db.set_alert_status(alert_id, status)
    return jsonify({"ok": True})


@app.get("/api/metrics")
def api_metrics():
    return jsonify({"url": _json_file(config.MODEL_DIR / "url_metrics.json"),
                    "graph": _json_file(config.MODEL_DIR / "graph_metrics.json")})


@app.get("/api/health")
def api_health():
    return jsonify({"status": "ok", "models": service.model_status(), "counts": db.counts()})


from app.extras import bp as extras_bp  # noqa: E402  (new API routes; see app/extras.py)

app.register_blueprint(extras_bp)


def create_app():
    db.init_db()
    return app


if __name__ == "__main__":
    create_app().run(host=config.HOST, port=config.PORT, debug=False)

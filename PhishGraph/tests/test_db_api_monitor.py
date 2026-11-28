import json
from pathlib import Path

from core import monitor

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "sample"


def test_sysmon_xml_parser():
    ev = monitor.parse_sysmon_xml((SAMPLE / "sysmon_sample_event.xml").read_text())
    assert ev["type"] == "network_connect" and ev["dest_port"] == 4444 and ev["source"] == "sysmon"


def test_db_roundtrip(temp_db):
    s = json.loads((SAMPLE / "session_suspicious.json").read_text())
    temp_db.add_events(s["events"], s["session"])
    assert len(temp_db.list_events(100, s["session"])) == len(s["events"])
    temp_db.add_alert("url", "t", "high", 0.9, "sum", {"a": 1})
    assert temp_db.list_alerts()[0]["evidence"] == {"a": 1}


def test_web_pages_and_url_api(temp_db):
    from app.main import app
    c = app.test_client()
    for page in ["/", "/url", "/domain", "/monitor", "/graph", "/alerts", "/performance", "/about"]:
        assert c.get(page).status_code == 200
    assert c.get("/static/css/style.css").status_code == 200
    r = c.post("/api/url/check", json={"url": "http://secure-login.paypa1-verify.xyz/account/update"})
    assert r.status_code == 200 and r.get_json()["verdict"] in ("Suspicious", "Malicious")
    assert c.post("/api/url/check", json={"url": ""}).status_code == 400


def test_graph_api_on_sample_session(temp_db):
    from app.main import app
    c = app.test_client()
    assert c.post("/api/monitor/load-sample", json={"which": "suspicious"}).status_code == 200
    r = c.post("/api/graph/analyze", json={"session": "sample_suspicious"}).get_json()
    assert r["n_nodes"] > 5 and "graph" in r and r["score"] >= 0
    assert c.post("/api/graph/analyze", json={"session": "nothing-here"}).status_code == 400


def test_api_trace_validation(temp_db):
    from app.main import app
    c = app.test_client()
    assert c.post("/api/monitor/api-trace", json={"traces": [{"bad": 1}]}).status_code == 400

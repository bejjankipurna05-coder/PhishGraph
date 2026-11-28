"""SQLite storage. The database file is created automatically (phishgraph.db in the project folder)."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime

from config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS url_checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, url TEXT, host TEXT, registered_domain TEXT,
  score REAL, verdict TEXT, model TEXT, details TEXT);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, ts REAL, type TEXT, pid INTEGER, ppid INTEGER, image TEXT,
  parent_image TEXT, cmdline TEXT, dest_ip TEXT, dest_port INTEGER, domain TEXT, file TEXT, registry_key TEXT,
  url TEXT, source TEXT, session TEXT);
CREATE TABLE IF NOT EXISTS api_traces (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, session TEXT, pid INTEGER, process TEXT, calls TEXT);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT, kind TEXT, title TEXT, severity TEXT, score REAL,
  summary TEXT, evidence TEXT, status TEXT DEFAULT 'new');
"""
EVENT_COLS = ["ts", "type", "pid", "ppid", "image", "parent_image", "cmdline", "dest_ip", "dest_port",
              "domain", "file", "registry_key", "url", "source", "session"]


def now():
    return datetime.now().isoformat(timespec="seconds")


@contextmanager
def connect():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    finally:
        con.close()


def init_db():
    with connect() as con:
        con.executescript(SCHEMA)


def add_url_check(url, host, reg, score, verdict, model, details):
    with connect() as con:
        con.execute("INSERT INTO url_checks(created,url,host,registered_domain,score,verdict,model,details) VALUES(?,?,?,?,?,?,?,?)",
                    (now(), url, host, reg, score, verdict, model, json.dumps(details)))


def list_url_checks(limit=100):
    with connect() as con:
        return [dict(r) for r in con.execute("SELECT * FROM url_checks ORDER BY id DESC LIMIT ?", (limit,))]


def add_events(events, session="default"):
    with connect() as con:
        for e in events:
            vals = [e.get(c) for c in EVENT_COLS[:-1]] + [e.get("session", session)]
            con.execute(f"INSERT INTO events(created,{','.join(EVENT_COLS)}) VALUES(?,{','.join('?' * len(EVENT_COLS))})",
                        [now()] + vals)
    return len(events)


def list_events(limit=300, session=None):
    with connect() as con:
        if session:
            q = con.execute("SELECT * FROM events WHERE session=? ORDER BY ts ASC, id ASC LIMIT ?", (session, limit))
        else:
            q = con.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(r) for r in q]


def sessions():
    with connect() as con:
        return [dict(r) for r in con.execute(
            "SELECT session, COUNT(*) AS n, MAX(created) AS last FROM events GROUP BY session ORDER BY last DESC")]


def add_api_trace(session, trace):
    with connect() as con:
        con.execute("INSERT INTO api_traces(created,session,pid,process,calls) VALUES(?,?,?,?,?)",
                    (now(), session, trace.get("pid"), trace.get("process"), json.dumps(trace.get("calls", []))))


def get_api_traces(session):
    with connect() as con:
        rows = con.execute("SELECT * FROM api_traces WHERE session=?", (session,)).fetchall()
    return [{"pid": r["pid"], "process": r["process"], "calls": json.loads(r["calls"])} for r in rows]


def add_alert(kind, title, severity, score, summary, evidence):
    with connect() as con:
        con.execute("INSERT INTO alerts(created,kind,title,severity,score,summary,evidence) VALUES(?,?,?,?,?,?,?)",
                    (now(), kind, title, severity, score, summary, json.dumps(evidence)))


def list_alerts(limit=100):
    with connect() as con:
        rows = [dict(r) for r in con.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))]
    for r in rows:
        r["evidence"] = json.loads(r["evidence"] or "{}")
    return rows


def set_alert_status(alert_id, status):
    with connect() as con:
        con.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))


def clear_session(session):
    with connect() as con:
        con.execute("DELETE FROM events WHERE session=?", (session,))
        con.execute("DELETE FROM api_traces WHERE session=?", (session,))


def counts():
    with connect() as con:
        return {t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("url_checks", "events", "alerts", "api_traces")}

"""Windows monitoring - READ ONLY and LOCAL ONLY.

What this file does:   reads information that Windows already has (running processes, open connections,
                       and - if you installed Sysmon - the Sysmon event log).
What it NEVER does:    start/stop/delete/block anything, change settings, open URLs, or send data anywhere.

Administrator rights:
  * Process list + connections (psutil): works without admin, but some system processes are hidden.
  * Sysmon event log: reading 'Microsoft-Windows-Sysmon/Operational' normally needs an elevated (Administrator)
    PowerShell or membership of the 'Event Log Readers' group. Sysmon itself must be installed by you.
Sysmon only RECORDS events. It does not decide what is malicious and it is not a full API-call trace.
"""
import json
import platform
import subprocess
import time
import xml.etree.ElementTree as ET
from datetime import datetime

try:
    import psutil
except ImportError:  # the app still starts; monitoring page will explain
    psutil = None

IS_WINDOWS = platform.system() == "Windows"
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _redact(cmd: str, redact: bool) -> str:
    return "(redacted)" if redact else (cmd or "")[:200]


def collect_processes(redact_cmdline=True, limit=400, session="live"):
    if psutil is None:
        return [], "psutil is not installed (pip install psutil)"
    events = []
    now = time.time()
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "create_time", "cmdline"]):
        try:
            info = p.info
            parent_image = ""
            try:
                parent_image = psutil.Process(info["ppid"]).exe() if info["ppid"] else ""
            except Exception:
                pass
            events.append({"ts": info.get("create_time") or now, "type": "process_create", "pid": info["pid"],
                           "ppid": info["ppid"], "image": info.get("exe") or info.get("name") or "",
                           "parent_image": parent_image, "cmdline": _redact(" ".join(info.get("cmdline") or []), redact_cmdline),
                           "source": "psutil", "session": session})
        except Exception:
            continue
        if len(events) >= limit:
            break
    return events, f"Collected {len(events)} running processes (snapshot, local only)."


def collect_connections(session="live"):
    if psutil is None:
        return [], "psutil is not installed"
    events, denied = [], False
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception:
        return [], "Could not read connections (try an Administrator PowerShell)."
    names = {}
    for c in conns:
        if not c.raddr or c.status != "ESTABLISHED" or c.pid is None:
            continue
        if c.raddr.ip.startswith(("127.", "::1")):
            continue
        if c.pid not in names:
            try:
                names[c.pid] = psutil.Process(c.pid).exe()
            except Exception:
                names[c.pid] = ""
                denied = True
        events.append({"ts": time.time(), "type": "network_connect", "pid": c.pid, "image": names[c.pid],
                       "dest_ip": c.raddr.ip, "dest_port": c.raddr.port, "source": "psutil", "session": session})
    msg = f"Collected {len(events)} established outbound connections."
    if denied:
        msg += " Some process names were hidden (run PowerShell as Administrator to see more)."
    return events, msg


SYSMON_IDS = {1: "process_create", 3: "network_connect", 7: "image_load", 11: "file_create", 13: "registry_set", 22: "dns_query"}


def parse_sysmon_xml(xml_text, session="sysmon"):
    """Convert ONE Sysmon event (XML string) to our normalised dictionary. Returns None if not supported."""
    root = ET.fromstring(xml_text)
    eid = int(root.find("e:System/e:EventID", NS).text)
    if eid not in SYSMON_IDS:
        return None
    data = {d.get("Name"): (d.text or "") for d in root.findall("e:EventData/e:Data", NS)}
    created = root.find("e:System/e:TimeCreated", NS).get("SystemTime", "")
    try:
        ts = datetime.fromisoformat(created.replace("Z", "+00:00")).timestamp()
    except ValueError:
        ts = time.time()
    ev = {"ts": ts, "type": SYSMON_IDS[eid], "source": "sysmon", "session": session,
          "pid": int(data.get("ProcessId", 0) or 0), "image": data.get("Image", ""), "process_guid": data.get("ProcessGuid")}
    if eid == 1:
        ev.update(ppid=int(data.get("ParentProcessId", 0) or 0), parent_image=data.get("ParentImage", ""),
                  cmdline="(redacted)")
    elif eid == 3:
        ev.update(dest_ip=data.get("DestinationIp"), dest_port=int(data.get("DestinationPort", 0) or 0),
                  domain=data.get("DestinationHostname") or None)
    elif eid == 22:
        ev.update(domain=data.get("QueryName"))
    elif eid == 11:
        ev.update(file=data.get("TargetFilename"))
    elif eid == 13:
        ev.update(registry_key=data.get("TargetObject"))
    elif eid == 7:
        ev.update(file=data.get("ImageLoaded"))
    return ev


def read_sysmon(max_events=300, session="sysmon"):
    """Read the newest Sysmon events with PowerShell Get-WinEvent (read-only)."""
    if not IS_WINDOWS:
        return [], "Not running on Windows: Sysmon cannot be read here. Use the sample data buttons instead."
    ps = ("Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents %d -ErrorAction Stop | "
          "ForEach-Object { $_.ToXml() }" % int(max_events))
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                             capture_output=True, text=True, timeout=60)
    except Exception as exc:
        return [], f"Could not start PowerShell: {exc}"
    if out.returncode != 0:
        return [], ("Could not read the Sysmon log. Is Sysmon installed, and is PowerShell running as Administrator? "
                    + out.stderr.strip()[:200])
    events = []
    for chunk in out.stdout.replace("</Event>", "</Event>\n").splitlines():
        chunk = chunk.strip()
        if chunk.startswith("<Event"):
            try:
                ev = parse_sysmon_xml(chunk, session)
                if ev:
                    events.append(ev)
            except Exception:
                continue
    return events, f"Read {len(events)} supported Sysmon events (IDs 1, 3, 7, 11, 13, 22)."


def environment_status():
    return {"platform": platform.system(), "is_windows": IS_WINDOWS, "psutil_installed": psutil is not None,
            "note": "Monitoring is read-only and local. Nothing is blocked, deleted or sent anywhere."}

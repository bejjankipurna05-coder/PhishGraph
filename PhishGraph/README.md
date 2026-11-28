# PhishGraph - URL + Windows behaviour detection with Graph Neural Networks

Final-year research prototype. It checks URLs/domains and builds a graph of Windows process, network, file, registry and API activity.
A GNN (GCN / GraphSAGE / GAT, written in plain PyTorch) gives a risk score with readable evidence.

**Read this first - honesty note**
- The demo models are trained on **synthetic (invented) data**. Their scores (about 100%) only prove the code runs. They are NOT real-world accuracy.
- Real results need real data (section 9). Only then should you quote numbers in your report.
- The app is **read-only and local**: it never runs malware, opens URLs, deletes/blocks anything or changes Windows.
- Not a replacement for commercial endpoint protection.

## Quick start (Windows + VS Code)

**1. Extract the ZIP.** Right-click `PhishGraph.zip` -> Extract All -> choose e.g. `C:\Projects`. You get `C:\Projects\PhishGraph`.

**2. Install Python** (3.10, 3.11 or 3.12) from python.org. Tick "Add python.exe to PATH". Check in PowerShell: `python --version`

**3. Open in VS Code.** Start VS Code -> File -> Open Folder -> choose `PhishGraph`. Open the terminal: Terminal -> New Terminal (it is PowerShell, already inside the folder).

**4. One-time setup (installs libraries, makes demo data, trains models, runs tests).** In the VS Code terminal:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\setup_demo.ps1
```
This takes a few minutes (PyTorch is large). The ExecutionPolicy line only affects this one terminal window.
Prefer manual steps? Run these one by one:
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m training.prepare_datasets --synthetic 4000
.\.venv\Scripts\python.exe -m training.train_url_models
.\.venv\Scripts\python.exe -m training.train_graph_models
```

**5. Start the app** (backend and frontend are one program):
```powershell
.\.venv\Scripts\python.exe run.py
```
**6. Open the browser** at http://127.0.0.1:5000 (only your computer can see it). Stop with Ctrl+C.

## Try it
- **URL test:** URL Detection page -> click an example or type `http://secure-login.paypa1-verify.xyz/account/update`. You get a verdict, score, reasons and feature bars. The URL is never opened.
- **Windows monitoring:** Windows Monitoring page -> "Snapshot: processes + connections" (works without Administrator, some processes hidden). Sysmon button needs Sysmon + Administrator PowerShell (see `docs/SYSMON_SETUP.md`).
- **Graph results:** load "SAMPLE suspicious session" on the Monitoring page, then Graph Visualization -> Build graph & score. Bigger red dots mattered most.
- **Alerts:** Alerts page; mark them reviewed / false positive.
- **Model comparison:** Model Performance page (reads `models\*.json` written by training).

## Pages
Home, URL Detection, Domain Analysis, Windows Monitoring, Graph Visualization, Alerts, Model Performance, About Project (full implemented / simulated / planned table).

## Project layout
`core\` features, domain rules, graph builder, GNNs, explanations, monitor, DB, service | `training\` dataset prep + training | `app\` Flask server, templates, CSS, JS |
`data\sample\` safe sample sessions | `tests\` 19 tests | `docs\` plan, data formats, Sysmon notes, screenshots | `backup_plan\`

## Sysmon vs API calls
Sysmon/Windows logs = events (process started, connection opened, file created). They are not every API call. API-call traces are a separate input (JSON, see `docs\DATA_FORMATS.md`).

## 9. Real datasets (you download them; check the terms)
- **PhishTank** verified phishing URLs: https://phishtank.org/developer_info.php -> save as `data\raw\verified_online.csv`
- **Tranco** popular domains (benign comparison; popular is not automatically safe): https://tranco-list.eu/ -> `data\raw\top-1m.csv`
```powershell
.\.venv\Scripts\python.exe -m training.prepare_datasets --phishtank data\raw\verified_online.csv --tranco data\raw\top-1m.csv --max-per-class 20000 --time-split
.\.venv\Scripts\python.exe -m training.train_url_models
```
- **Endpoint behaviour:** use your own authorised lab sessions (JSONL, `docs\DATA_FORMATS.md`) or a public API-call dataset after checking its licence:
`.\.venv\Scripts\python.exe -m training.train_graph_models --real-file data\raw\behaviour_sessions.jsonl`
Then the Model Performance page shows "REAL data run". Never run malware on your own PC; use an isolated VM.

## Common errors
| Problem | Fix |
|---|---|
| `python` not recognised | Reinstall Python and tick "Add to PATH"; reopen VS Code |
| `running scripts is disabled` | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| pip fails on `torch` | Use Python 3.10-3.12 (64-bit); update pip; retry |
| Page has no styling | Hard refresh Ctrl+F5; make sure you opened http://127.0.0.1:5000 from `run.py` |
| "Port 5000 in use" | Change `PORT` in `config.py` |
| Model shows "not trained" | Run the training commands in step 4 |
| Sysmon read fails | Install Sysmon and use PowerShell as Administrator |
| Tests: `ModuleNotFoundError` | Use `.\.venv\Scripts\python.exe -m pytest -q` from the project folder |

## What is actually working (checked on Linux; please re-check on your Windows PC)
Working: URL features + 3 models, domain rules, graph building, GCN/GraphSAGE/GAT training, explanations, SQLite, all 8 pages, 19 tests.
Needs your testing on Windows: live process/connection snapshot, Sysmon reader.
Not done: temporal GNN, real URL-click-to-process linking, relational (edge-typed) GNN, drift/robustness tests, evaluation on real data.
Before changing files see `backup_plan\BACKUP_PLAN.md`.

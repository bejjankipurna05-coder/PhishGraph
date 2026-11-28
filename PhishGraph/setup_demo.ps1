# PhishGraph one-time setup (run in PowerShell, inside the PhishGraph folder):  .\setup_demo.ps1
# It: 1) makes a virtual environment  2) installs libraries  3) makes DEMO (synthetic) data
#     4) trains the models  5) runs the tests.   It does NOT change anything else on your PC.
$ErrorActionPreference = "Stop"
if (-not (Test-Path ".venv")) { python -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe -m training.prepare_datasets --synthetic 4000
& .\.venv\Scripts\python.exe -m training.train_url_models
& .\.venv\Scripts\python.exe -m training.train_graph_models
& .\.venv\Scripts\python.exe -m pytest -q
Write-Host "`nSetup finished. Start the app with:  .\.venv\Scripts\python.exe run.py" -ForegroundColor Green

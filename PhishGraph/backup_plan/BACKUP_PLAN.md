# Backup plan (do this BEFORE you change any file)

1. Close the app (Ctrl+C in the terminal).
2. In PowerShell, from the folder that CONTAINS PhishGraph:
   `Copy-Item -Recurse PhishGraph "PhishGraph_backup_$(Get-Date -Format yyyyMMdd_HHmm)"`
3. Also copy `phishgraph.db` if you want to keep your alerts and history.
4. Change files one feature at a time. After each change run: `.\.venv\Scripts\python.exe -m pytest -q`
5. If something breaks, delete the broken folder and copy the backup back.
Rules used while building this project: add features one at a time, never remove existing features, keep the existing UI design.

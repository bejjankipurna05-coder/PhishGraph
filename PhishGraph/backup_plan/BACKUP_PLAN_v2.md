# Backup plan for update 2 (made BEFORE any file was changed)

1. Before editing, the full original project was copied to `PhishGraph_backup_original/` (also shipped as
   `PhishGraph_original_backup.zip`).
2. The 19 original tests were run first and passed (baseline).
3. Features were added one at a time, each as new files; the full test suite was run after each step.
4. After finishing, the project was compared against the backup: only `app/main.py` differs (3 added lines).
5. To roll back: delete the new files listed in `docs/NEW_FEATURES.md` and remove the 3 added lines at the end of
   `app/main.py` (or simply restore the original ZIP).

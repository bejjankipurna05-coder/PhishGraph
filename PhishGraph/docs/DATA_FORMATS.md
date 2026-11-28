# Data formats

## Event (one JSON object per event)
`ts` (seconds), `type` (process_create | network_connect | dns_query | file_create | image_load | registry_set | url_visit),
`pid`, `ppid`, `image`, `parent_image`, `cmdline`, `dest_ip`, `dest_port`, `domain`, `file`, `registry_key`, `url`, `source`.
Unused fields can be left out. See `data/sample/session_suspicious.json`.

## API-call trace (SEPARATE input - Sysmon does not provide this)
`{"pid": 1234, "process": "x.exe", "calls": [{"ts": 1, "api": "CreateFileW"}, ...]}`
Paste it on the Windows Monitoring page, or POST it to `/api/monitor/api-trace`.
Real API traces need another tool (API monitor in an isolated lab VM) or a public dataset (check its licence).

## Your own lab sessions for training (`--real-file`)
One JSON object per line (JSONL): `{"label": 0 or 1, "events": [...], "api_traces": [...]}`
Run: `python -m training.train_graph_models --real-file data\raw\behaviour_sessions.jsonl`
For real data, split by malware family or date instead of the random split used for the demo.

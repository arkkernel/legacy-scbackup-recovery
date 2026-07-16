# Recovery workflow

Preserve the original, operate on an authorized local copy, estimate size, choose a path, extract to
a new empty directory, validate, and review only the output you are permitted to access.

| Backup condition | Tool |
|---|---|
| Small enough for in-memory official engine | `scbackup_official_extract.js` |
| Below 2 GiB but too large for MEMFS | `scbackup_stream_extract.js` |
| At or above 2 GiB | `scbackup_large_extract.py` |

```bash
node tools/scbackup_official_probe.js --js /path/to/a.out.js --wasm /path/to/a.out.wasm \
  --backup /path/to/minimized-synthetic-file
python tools/scbackup_large_extract.py /path/to/backup-file --out /path/to/new-output
```

Prefer `SCBACKUP_RAW_PASSWORD` on shared systems because command arguments can be recorded. Never
place a real recovery report inside this repository.


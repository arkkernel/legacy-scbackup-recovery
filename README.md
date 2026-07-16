# Legacy SCBackup Recovery

An evidence-led toolkit and research record for authorized recovery of legacy Secret Calculator
backup archives.

> **Authorized use only.** Use this project only on backups you own or have explicit permission to
> recover. Never commit backup material or recovered content.

**Status:** research and archival recovery; not a supported vendor utility. This repository is a
public-review candidate and contains no real samples or proprietary engine assets.

## Findings and confidence

**Confirmed observations:** studied outer backups are ZIP containers with encrypted
`Documents.sczip`, `AppSupport.sczip`, and metadata entries; the encryption flag identifies
traditional ZipCrypto; successful recovery is established by uncompressed size and CRC-32; and
nested `.sczip` entries are ordinary ZIP containers after outer decryption. Standard tools rejected
studied archives that the original engine and full CRC-validated decryption recovered.

**Inferences:** the original application likely used the archived Emscripten engine as its ZIP
compatibility layer. **Unresolved:** the historical code path that produced or accepted the
incompatible ZipCrypto check byte. This project does not claim that cause was proven.

```text
backup container (encrypted ZipCrypto entries)
├── Documents.sczip     -> user documents ZIP
├── AppSupport.sczip    -> application-support ZIP
└── AExportedData.json  -> metadata
```

## Three extraction paths

1. `scbackup_official_extract.js` uses the archived official engine in memory for small backups.
2. `scbackup_stream_extract.js` mounts host storage through NODEFS, avoiding MEMFS duplication, for
   files below the engine's signed 32-bit file-offset boundary.
3. `scbackup_large_extract.py` independently streams encrypted bytes through ZipCrypto and raw
   DEFLATE, then validates size and CRC-32. It is the path for files at or above 2 GiB.

The official paths require legally obtained `a.out.js` and `a.out.wasm`; they are not distributed.

## Requirements and installation

- Python 3.10 or newer
- Node.js 20 or newer for official-engine helpers
- `zip` for generating encrypted synthetic fixtures

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
npm run check
```

## Quick start

Generate a harmless encrypted fixture, then recover it with its synthetic password:

```bash
python tools/generate_synthetic_backup.py /tmp/example-fixture.zip
python tools/scbackup_large_extract.py /tmp/example-fixture.zip \
  --out /tmp/example-recovery --raw-password synthetic-testing-only
```

Official-engine examples use generic paths:

```bash
node tools/scbackup_official_extract.js --js /path/to/a.out.js --wasm /path/to/a.out.wasm \
  --backup /path/to/backup-file --out /path/to/output
node tools/scbackup_stream_extract.js --js /path/to/a.out.js --wasm /path/to/a.out.wasm \
  --backup /path/to/backup-file --out /path/to/output
```

| Backup condition | Recommended tool |
|---|---|
| Small enough for the in-memory official engine | `scbackup_official_extract.js` |
| Below 2 GiB but too large for MEMFS | `scbackup_stream_extract.js` |
| At or above 2 GiB | `scbackup_large_extract.py` |

Python recovery creates:

```text
output/
├── outer/       # validated decrypted outer entries
└── recovered/   # safely expanded nested ZIP contents
```

Every streamed outer entry is written to a sibling `.partial` file. Only after uncompressed size
and CRC-32 match central-directory metadata is it atomically renamed. CRC-32 detects damage and a
wrong password but is not a cryptographic authenticity check.

## Privacy, limitations, and disclosure

Work on an offline copy, restrict output permissions, preserve originals, and securely remove
working data according to policy. Encrypted personal backups remain sensitive and must never be
published. Tools reject traversal and symbolic-link entries, but users should still isolate work.

Known limits include proprietary archived-engine dependency, weak legacy encryption, standard ZIP
tool incompatibility, memory duplication in MEMFS, a signed 32-bit offset boundary, unsupported
compression methods, possible damaged archives, and no guarantee for newer backup variants. See
[technical limitations](docs/technical-limitations.md) and the [threat model](docs/threat-model.md).
Report concerns privately as described in [responsible disclosure](docs/responsible-disclosure.md).

## Repository layout and testing

`tools/` holds recovery utilities, `tests/` dynamically builds synthetic fixtures, `docs/` records
the analysis, `samples/` explains the no-real-data policy, and `reports/` contains redacted schema
examples. Proprietary engine tests are optional and must use `SCBACKUP_ENGINE_JS` and
`SCBACKUP_ENGINE_WASM`.

```bash
pytest
ruff check .
mypy
npm run check
```

Original code is available under the [MIT License](LICENSE). Proprietary application assets are not
licensed or redistributed by this project.


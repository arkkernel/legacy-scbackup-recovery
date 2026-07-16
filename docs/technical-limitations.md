# Technical limitations

- Standard ZIP tools may reject the studied legacy archives; the exact historical check-byte cause
  remains unresolved.
- Traditional ZipCrypto is cryptographically weak and should not protect current sensitive data.
- Official workflows depend on archived proprietary engine assets that this project cannot provide.
- MEMFS duplicates data in memory and JavaScript engines impose practical contiguous-array limits.
- NODEFS avoids that duplication but the archived engine has a signed 32-bit file-offset boundary,
  making the independent streaming path necessary around 2 GiB.
- No compatibility guarantee is made for `.scbackupx` or other format variants.
- The Python path supports stored and raw-DEFLATE entries only.
- Truncated, corrupted, ZIP64-edge-case, or intentionally hostile archives may remain unrecoverable.


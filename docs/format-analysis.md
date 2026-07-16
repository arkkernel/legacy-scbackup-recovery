# Format analysis

## Confidence labels

- **Confirmed:** The studied outer file is a ZIP container. Expected entries include
  `Documents.sczip`, `AppSupport.sczip`, and `AExportedData.json`.
- **Confirmed:** Outer entries set ZIP general-purpose bit 0 and use traditional ZipCrypto.
- **Confirmed:** After decryption, `.sczip` entries are nested ZIP files. An empty nested ZIP can be
  the 22-byte end-of-central-directory signature beginning `PK 05 06` with zero counts.
- **Confirmed:** Full uncompressed size and CRC-32 validation accepted recovered data that standard
  ZIP tools rejected.
- **Unresolved:** why the legacy engine accepted an archive whose ZipCrypto header check was
  incompatible with standard tooling.

Local headers precede entry data and provide filename/extra-field lengths needed to locate the
encrypted stream. The central directory is authoritative for entry inventory, compressed and
uncompressed sizes, method, CRC-32, flags, and local-header offset. These fields can differ when
general-purpose bit 3 indicates a trailing data descriptor, so the extractor bounds reads using the
central directory rather than scanning for signatures. A 12-byte ZipCrypto encryption header comes
before compressed bytes. Methods 0 (stored) and 8 (raw DEFLATE) are supported.

CRC-32 is computed over plaintext output and compared only after decompression completes. It is an
integrity and password-correctness signal, not protection against a maliciously modified archive.


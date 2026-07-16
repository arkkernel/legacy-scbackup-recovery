# Security policy

## Supported scope

Security reports about the current repository, its synthetic fixture generator, path handling,
or data exposure risks are welcome. Legacy vendor software and proprietary archived engines are
outside this project's maintenance scope.

Report concerns privately to `security-contact@example.com` before public disclosure. This is a
placeholder address that maintainers must replace before publication.

Do not attach real backups, recovered data, filenames, photos, notes, databases, credentials,
private keys, recovery logs, or proprietary application assets. Provide a minimal synthetic
reproducer instead.

## Password handling

Traditional ZipCrypto is weak and does not provide modern confidentiality. The historical raw
password default retained by some tools is an interoperability constant, not a secret or a user
credential. Prefer `--raw-password` or `SCBACKUP_RAW_PASSWORD`; command-line values may appear in
process listings and shell history, so the environment variable is safer on shared systems.


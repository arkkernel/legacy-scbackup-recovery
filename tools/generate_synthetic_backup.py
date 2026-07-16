#!/usr/bin/env python3
"""Generate a harmless, synthetic encrypted fixture for authorized testing only."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

DEFAULT_PASSWORD = "synthetic-testing-only"
CHUNK = 1024 * 1024
MAX_SYNTHETIC_PAYLOAD = 512 * CHUNK


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def _write_nested(path: Path, files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)


def _write_documents(path: Path, payload_size: int) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        with archive.open("document.txt", "w") as document:
            document.write(b"synthetic document\n")
            remaining = payload_size
            block = b"S" * CHUNK
            while remaining:
                portion = block[: min(remaining, len(block))]
                document.write(portion)
                remaining -= len(portion)
        archive.writestr("tiny-image.bin", b"FAKEIMG\x00\x01")


def generate(output: Path, password: str, payload_size: int = 0) -> list[Path]:
    """Create one encrypted outer ZIP using generated content only."""
    zip_command = shutil.which("zip")
    if zip_command is None:
        raise RuntimeError("The local 'zip' command is required to write traditional ZipCrypto")
    if output.exists() and output.is_symlink():
        raise ValueError("Refusing a symbolic-link output")
    if payload_size < 0:
        raise ValueError("Payload size must be non-negative")
    if payload_size > MAX_SYNTHETIC_PAYLOAD:
        raise ValueError("Payload size exceeds the 512 MiB synthetic-fixture safety limit")

    output.parent.mkdir(parents=True, exist_ok=True)
    partial = output.with_name(output.name + ".partial")
    partial.unlink(missing_ok=True)
    try:
        with tempfile.TemporaryDirectory(prefix="synthetic-scbackup-") as temporary:
            root = Path(temporary)
            documents = root / "Documents.sczip"
            app_support = root / "AppSupport.sczip"
            metadata = root / "AExportedData.json"
            _write_documents(documents, payload_size)
            _write_nested(app_support, {"note.txt": b"synthetic note\n"})
            metadata.write_text(
                json.dumps({"synthetic": True, "items": ["document.txt", "note.txt"]}) + "\n",
                encoding="utf-8",
            )
            command = [
                zip_command,
                "-q",
                "-j",
                "-P",
                password,
                "-",
                str(documents),
                str(app_support),
                str(metadata),
            ]
            with partial.open("wb") as destination:
                completed = subprocess.run(
                    command, check=False, stdout=destination, stderr=subprocess.PIPE, text=False
                )
            if completed.returncode != 0:
                detail = completed.stderr.decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"zip failed with exit code {completed.returncode}: {detail}")
        partial.replace(output)
        return [output]
    except Exception:
        partial.unlink(missing_ok=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="Output path for the synthetic archive")
    parser.add_argument("--password", default=DEFAULT_PASSWORD, help="Synthetic fixture password")
    parser.add_argument(
        "--payload-size", type=int, default=0, help="Extra synthetic document bytes (not multi-GiB)"
    )
    args = parser.parse_args()
    try:
        generated = generate(args.output, args.password, args.payload_size)
    except (OSError, RuntimeError, ValueError) as error:
        print(f"Generation failed: {error}", file=sys.stderr)
        return 1
    for path in generated:
        print(f"{path.name}  sha256={sha256_file(path)}  bytes={path.stat().st_size}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

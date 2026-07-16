#!/usr/bin/env python3
"""
scbackup_minimize.py

Create a tiny, structurally valid ZIP containing exactly one encrypted entry
copied byte-for-byte from a larger .scbackup file.

Purpose:
- Preserve the original ZipCrypto header and encrypted payload.
- Preserve the selected entry's metadata.
- Exclude the large AppSupport payload and exported JSON.
- Produce a minimal sample suitable for password/key-derivation testing.

The source file is never modified.

Authorized use only: operate solely on data you own or may legally recover.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
import zipfile
from pathlib import Path

CENTRAL_FIXED = struct.Struct("<4s6H3L5H2L")
EOCD = struct.Struct("<4s4H2LH")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def central_records(path: Path, start_dir: int) -> list[tuple[int, int, bytes]]:
    records: list[tuple[int, int, bytes]] = []
    with path.open("rb") as handle:
        handle.seek(start_dir)
        while True:
            start = handle.tell()
            fixed = handle.read(CENTRAL_FIXED.size)
            if len(fixed) < 4:
                break

            signature = fixed[:4]
            if signature != b"PK\x01\x02":
                break
            if len(fixed) != CENTRAL_FIXED.size:
                raise ValueError("Truncated central-directory record")

            fields = CENTRAL_FIXED.unpack(fixed)
            filename_length = fields[10]
            extra_length = fields[11]
            comment_length = fields[12]
            variable = handle.read(filename_length + extra_length + comment_length)
            if len(variable) != filename_length + extra_length + comment_length:
                raise ValueError("Truncated central-directory variable fields")

            raw = fixed + variable
            records.append((start, len(raw), raw))

    return records


def minimize(source: Path, output: Path, entry_name: str | None) -> dict:
    if source.is_symlink():
        raise ValueError("Refusing a symbolic-link input")
    if output.exists() and output.is_symlink():
        raise ValueError("Refusing a symbolic-link output")
    with zipfile.ZipFile(source) as archive:
        infos = archive.infolist()
        encrypted = [
            (index, info)
            for index, info in enumerate(infos)
            if not info.is_dir() and (info.flag_bits & 0x1)
        ]
        if not encrypted:
            raise ValueError("No encrypted file entries were found")

        if entry_name:
            selected = next(
                ((index, info) for index, info in encrypted if info.filename == entry_name),
                None,
            )
            if selected is None:
                available = ", ".join(info.filename for _, info in encrypted)
                raise ValueError(
                    f"Encrypted entry {entry_name!r} not found. Available: {available}"
                )
        else:
            selected = min(encrypted, key=lambda pair: pair[1].compress_size)

        selected_index, info = selected

        ordered_offsets = sorted(
            (item.header_offset, idx)
            for idx, item in enumerate(infos)
        )
        next_offset = archive.start_dir
        for position, (_offset, idx) in enumerate(ordered_offsets):
            if idx == selected_index:
                if position + 1 < len(ordered_offsets):
                    next_offset = ordered_offsets[position + 1][0]
                break

        local_length = next_offset - info.header_offset
        if local_length <= 0:
            raise ValueError("Invalid local-record length")

        records = central_records(source, archive.start_dir)
        if len(records) != len(infos):
            raise ValueError(
                "Central-directory count differs from zipfile inventory; "
                "refusing to construct an ambiguous sample"
            )

        selected_central = bytearray(records[selected_index][2])
        if selected_central[:4] != b"PK\x01\x02":
            raise ValueError("Selected central record has an invalid signature")

        # Relative offset of local header is at byte 42 in a central record.
        struct.pack_into("<L", selected_central, 42, 0)

        with source.open("rb") as handle:
            handle.seek(info.header_offset)
            local_record = handle.read(local_length)
        if len(local_record) != local_length:
            raise ValueError("Could not read the complete local entry record")
        if local_record[:4] != b"PK\x03\x04":
            raise ValueError("Selected local record has an invalid signature")

    output.parent.mkdir(parents=True, exist_ok=True)
    central_offset = len(local_record)
    central_size = len(selected_central)

    end_record = EOCD.pack(
        b"PK\x05\x06",
        0,  # disk number
        0,  # central-directory disk
        1,  # entries on this disk
        1,  # total entries
        central_size,
        central_offset,
        0,  # comment length
    )

    partial = output.with_name(output.name + ".partial")
    try:
        partial.write_bytes(local_record + selected_central + end_record)
        partial.replace(output)
    except Exception:
        partial.unlink(missing_ok=True)
        raise

    with zipfile.ZipFile(output) as check:
        check_infos = check.infolist()
        if len(check_infos) != 1:
            raise ValueError("Output validation failed: expected one entry")
        check_info = check_infos[0]
        if check_info.filename != info.filename:
            raise ValueError("Output validation failed: entry name changed")
        if check_info.CRC != info.CRC:
            raise ValueError("Output validation failed: CRC changed")
        if check_info.compress_size != info.compress_size:
            raise ValueError("Output validation failed: compressed size changed")
        if check_info.file_size != info.file_size:
            raise ValueError("Output validation failed: uncompressed size changed")
        if not (check_info.flag_bits & 0x1):
            raise ValueError("Output validation failed: encryption flag was lost")

    return {
        "source": str(source.resolve()),
        "source_sha256": sha256_file(source),
        "output": str(output.resolve()),
        "output_sha256": sha256_file(output),
        "output_size": output.stat().st_size,
        "entry": info.filename,
        "encrypted_payload_size": info.compress_size,
        "uncompressed_size": info.file_size,
        "crc32": f"{info.CRC:08x}",
        "compression_method": info.compress_type,
        "encryption": "ZipCrypto" if info.flag_bits & 0x1 else "none",
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create a privacy-preserving one-entry .scbackup sample."
    )
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--entry",
        help="Encrypted entry to retain; defaults to the smallest encrypted entry",
    )
    parser.add_argument("--json-report", type=Path)
    args = parser.parse_args()

    if not args.source.is_file():
        print(f"Not a file: {args.source}", file=sys.stderr)
        return 2

    try:
        report = minimize(args.source, args.output, args.entry)
    except Exception as exc:
        print(f"Minimization failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    print("=" * 78)
    print("SCBACKUP PRIVACY-PRESERVING MINIMIZER")
    print("=" * 78)
    for key, value in report.items():
        print(f"{key}: {value}")

    if args.json_report:
        import json
        args.json_report.parent.mkdir(parents=True, exist_ok=True)
        args.json_report.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"JSON report: {args.json_report}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

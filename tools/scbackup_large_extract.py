#!/usr/bin/env python3
"""Stream and validate authorized recovery of legacy encrypted backup entries.

Use only with data you own or are explicitly authorized to recover. The tool never prints
recovered content and processes entry payloads in bounded chunks.
"""

from __future__ import annotations

import argparse
import binascii
import hashlib
import json
import os
import shutil
import stat
import struct
import sys
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any, BinaryIO

CHUNK = 1024 * 1024
PROGRESS_INTERVAL = 256 * CHUNK

DEFAULT_PASSWORD = (
    "secretcalc-"
    "da3e2b044d8faa25e21e4e8b951abb09"
)

LOCAL_HEADER = struct.Struct("<4s5H3L2H")


def make_crc_table() -> list[int]:
    table = []

    for value in range(256):
        crc = value

        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xEDB88320
            else:
                crc >>= 1

        table.append(crc)

    return table


CRC_TABLE = make_crc_table()


class ZipCrypto:
    def __init__(self, password: bytes) -> None:
        self.key0 = 0x12345678
        self.key1 = 0x23456789
        self.key2 = 0x34567890

        for value in password:
            self._update(value)

    @staticmethod
    def _crc32_byte(value: int, crc: int) -> int:
        return (
            (crc >> 8) ^
            CRC_TABLE[(crc ^ value) & 0xFF]
        ) & 0xFFFFFFFF

    def _update(self, plain_byte: int) -> None:
        self.key0 = self._crc32_byte(
            plain_byte,
            self.key0,
        )

        self.key1 = (
            self.key1 +
            (self.key0 & 0xFF)
        ) & 0xFFFFFFFF

        self.key1 = (
            self.key1 * 134775813 + 1
        ) & 0xFFFFFFFF

        self.key2 = self._crc32_byte(
            (self.key1 >> 24) & 0xFF,
            self.key2,
        )

    def decrypt(self, data: bytes) -> bytes:
        output = bytearray(len(data))

        for index, cipher_byte in enumerate(data):
            temporary = self.key2 | 2

            plain_byte = cipher_byte ^ (
                (
                    temporary *
                    (temporary ^ 1)
                ) >> 8
            ) & 0xFF

            self._update(plain_byte)
            output[index] = plain_byte

        return bytes(output)


def safe_target(
    base: Path,
    member_name: str,
) -> Path:
    base = base.resolve()
    target = (base / member_name).resolve()

    if target != base and base not in target.parents:
        raise ValueError(
            f"Unsafe archive path: {member_name}"
        )

    return target


def is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (
        info.external_attr >> 16
    ) & 0xFFFF

    return stat.S_ISLNK(mode)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()

    with path.open("rb") as handle:
        while block := handle.read(CHUNK):
            digest.update(block)

    return digest.hexdigest()


def get_data_offset(
    source: BinaryIO,
    info: zipfile.ZipInfo,
) -> int:
    source.seek(info.header_offset)

    raw = source.read(LOCAL_HEADER.size)

    if len(raw) != LOCAL_HEADER.size:
        raise ValueError(
            f"Truncated local header: {info.filename}"
        )

    fields = LOCAL_HEADER.unpack(raw)

    signature = fields[0]
    filename_length = fields[9]
    extra_length = fields[10]

    if signature != b"PK\x03\x04":
        raise ValueError(
            f"Invalid ZIP header: {info.filename}"
        )

    return (
        info.header_offset +
        LOCAL_HEADER.size +
        filename_length +
        extra_length
    )


def decrypt_outer_entry(
    source: BinaryIO,
    info: zipfile.ZipInfo,
    password: bytes,
    target: Path,
) -> dict:
    if not info.flag_bits & 1:
        raise ValueError(
            f"Entry is not encrypted: {info.filename}"
        )

    if is_symlink(info):
        raise ValueError(
            f"Refusing symbolic link: {info.filename}"
        )

    if info.compress_size < 12:
        raise ValueError(
            f"Invalid encrypted entry: {info.filename}"
        )

    source.seek(get_data_offset(source, info))

    crypto = ZipCrypto(password)

    encrypted_header = source.read(12)

    if len(encrypted_header) != 12:
        raise ValueError(
            f"Truncated encryption header: {info.filename}"
        )

    # Intentionally do not reject the password based only on
    # the legacy ZipCrypto header-check byte. These backups use
    # a nonstandard value that macOS unzip rejects. Full size and
    # CRC verification below establish whether decryption worked.
    decrypted_header = crypto.decrypt(
        encrypted_header
    )

    remaining = info.compress_size - 12

    if info.compress_type == zipfile.ZIP_DEFLATED:
        decompressor = zlib.decompressobj(-15)
    elif info.compress_type == zipfile.ZIP_STORED:
        decompressor = None
    else:
        raise ValueError(
            f"Unsupported compression method "
            f"{info.compress_type}: {info.filename}"
        )

    target.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    partial = target.with_name(
        target.name + ".partial"
    )

    written = 0
    encrypted_read = 0
    crc = 0
    last_progress = 0

    try:
        with partial.open("wb") as destination:
            while remaining > 0:
                encrypted = source.read(
                    min(CHUNK, remaining)
                )

                if not encrypted:
                    raise ValueError(
                        f"Truncated entry: {info.filename}"
                    )

                remaining -= len(encrypted)
                encrypted_read += len(encrypted)

                compressed_plain = crypto.decrypt(
                    encrypted
                )

                if decompressor is None:
                    plain = compressed_plain
                else:
                    plain = decompressor.decompress(
                        compressed_plain
                    )

                if plain:
                    destination.write(plain)
                    written += len(plain)
                    crc = binascii.crc32(
                        plain,
                        crc,
                    )

                if written > info.file_size:
                    raise ValueError(
                        f"Recovered data exceeds expected "
                        f"size for {info.filename}"
                    )

                if (
                    encrypted_read - last_progress >=
                    PROGRESS_INTERVAL
                ):
                    percent = (
                        encrypted_read /
                        (info.compress_size - 12)
                    ) * 100

                    print(
                        f"  {info.filename}: "
                        f"{percent:.1f}% decrypted",
                        file=sys.stderr,
                    )

                    last_progress = encrypted_read

            if decompressor is not None:
                tail = decompressor.flush()

                if tail:
                    destination.write(tail)
                    written += len(tail)
                    crc = binascii.crc32(
                        tail,
                        crc,
                    )

        crc &= 0xFFFFFFFF

        if written != info.file_size:
            raise ValueError(
                f"Size mismatch for {info.filename}: "
                f"expected {info.file_size}, "
                f"recovered {written}"
            )

        if crc != info.CRC:
            raise ValueError(
                f"CRC mismatch for {info.filename}: "
                f"expected {info.CRC:08x}, "
                f"recovered {crc:08x}"
            )

        partial.replace(target)

        return {
            "name": info.filename,
            "output": str(target),
            "recovered_size": written,
            "crc32": f"{crc:08x}",
            "decrypted_header_hex":
                decrypted_header.hex(),
            "sha256": sha256_file(target),
            "success": True,
        }

    except Exception:
        partial.unlink(missing_ok=True)
        raise


def extract_nested_zip(
    archive_path: Path,
    output_dir: Path,
) -> dict:
    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    count = 0
    total = 0

    with zipfile.ZipFile(archive_path) as archive:
        for info in archive.infolist():
            if is_symlink(info):
                raise ValueError(
                    f"Refusing nested symbolic link: "
                    f"{info.filename}"
                )

            target = safe_target(
                output_dir,
                info.filename,
            )

            if info.is_dir():
                target.mkdir(
                    parents=True,
                    exist_ok=True,
                )
                continue

            target.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            partial = target.with_name(
                target.name + ".partial"
            )

            try:
                with archive.open(info) as nested_source, partial.open("wb") as nested_output:
                    shutil.copyfileobj(
                        nested_source,
                        nested_output,
                        length=CHUNK,
                    )

                partial.replace(target)

            except Exception:
                partial.unlink(missing_ok=True)
                raise

            count += 1
            total += target.stat().st_size

            if count % 500 == 0:
                print(
                    f"  {archive_path.name}: "
                    f"{count:,} files extracted",
                    file=sys.stderr,
                )

    return {
        "archive": str(archive_path),
        "output": str(output_dir),
        "files_extracted": count,
        "bytes_extracted": total,
        "success": True,
    }


def recover(
    backup: Path,
    output: Path,
    outer_only: bool,
    password: bytes = DEFAULT_PASSWORD.encode("utf-8"),
) -> dict:
    started = time.monotonic()

    outer_dir = output / "outer"
    recovered_dir = output / "recovered"

    outer_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    recovered_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    report: dict[str, Any] = {
        "source": str(backup.resolve()),
        "source_size": backup.stat().st_size,
        "output": str(output.resolve()),
        "outer_entries": [],
        "nested_archives": [],
        "success": False,
    }

    with zipfile.ZipFile(backup) as archive:
        infos = archive.infolist()

        if not infos:
            raise ValueError(
                "The backup contains no entries"
            )

        with backup.open("rb") as raw:
            for info in infos:
                if info.is_dir():
                    continue

                print(
                    f"Decrypting outer entry: "
                    f"{info.filename}",
                    file=sys.stderr,
                )

                target = safe_target(
                    outer_dir,
                    info.filename,
                )

                if info.flag_bits & 1:
                    result = decrypt_outer_entry(
                        raw,
                        info,
                        password,
                        target,
                    )
                else:
                    target.parent.mkdir(
                        parents=True,
                        exist_ok=True,
                    )

                    partial = target.with_name(target.name + ".partial")
                    try:
                        with archive.open(info) as plain_source, partial.open("wb") as plain_output:
                            shutil.copyfileobj(
                                plain_source,
                                plain_output,
                                length=CHUNK,
                            )
                        partial.replace(target)
                    except Exception:
                        partial.unlink(missing_ok=True)
                        raise

                    result = {
                        "name": info.filename,
                        "output": str(target),
                        "recovered_size":
                            target.stat().st_size,
                        "crc32": f"{info.CRC:08x}",
                        "sha256":
                            sha256_file(target),
                        "success": True,
                    }

                report["outer_entries"].append(
                    result
                )

                print(
                    f"Recovered: {info.filename} "
                    f"({result['recovered_size']:,} bytes)",
                    file=sys.stderr,
                )

    if not outer_only:
        for archive_name in (
            "Documents.sczip",
            "AppSupport.sczip",
        ):
            archive_path = outer_dir / archive_name

            if not archive_path.exists():
                continue

            print(
                f"Extracting nested archive: "
                f"{archive_name}",
                file=sys.stderr,
            )

            nested_destination = (
                recovered_dir /
                archive_path.stem
            )

            result = extract_nested_zip(
                archive_path,
                nested_destination,
            )

            report["nested_archives"].append(
                result
            )

            print(
                f"Extracted {result['files_extracted']:,} "
                f"files from {archive_name}",
                file=sys.stderr,
            )

    report["elapsed_seconds"] = round(
        time.monotonic() - started,
        3,
    )

    report["success"] = True

    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Stream-decrypt large Secret Calculator "
            ".scbackup files."
        )
    )

    parser.add_argument(
        "backup",
        type=Path,
    )

    parser.add_argument(
        "--out",
        type=Path,
        required=True,
    )

    parser.add_argument(
        "--outer-only",
        action="store_true",
    )

    parser.add_argument(
        "--json-report",
        type=Path,
    )
    parser.add_argument(
        "--raw-password",
        default=os.environ.get("SCBACKUP_RAW_PASSWORD", DEFAULT_PASSWORD),
        help="Raw interoperability password (default: SCBACKUP_RAW_PASSWORD or historical value)",
    )

    args = parser.parse_args()

    if not args.backup.is_file():
        print(
            f"Not a file: {args.backup}",
            file=sys.stderr,
        )
        return 2

    if args.backup.is_symlink():
        print("Refusing a symbolic-link input", file=sys.stderr)
        return 2

    if args.out.exists() and args.out.is_symlink():
        print("Refusing a symbolic-link output directory", file=sys.stderr)
        return 2

    try:
        report = recover(
            args.backup,
            args.out,
            args.outer_only,
            args.raw_password.encode("utf-8"),
        )

    except Exception as error:
        print(
            f"Recovery failed: "
            f"{type(error).__name__}: {error}",
            file=sys.stderr,
        )
        return 1

    rendered = json.dumps(
        report,
        indent=2,
    )

    print(rendered)

    if args.json_report:
        args.json_report.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        args.json_report.write_text(
            rendered + "\n",
            encoding="utf-8",
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

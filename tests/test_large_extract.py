from __future__ import annotations

import shutil
import stat
import zipfile
import zlib
from pathlib import Path

import pytest

from tools.generate_synthetic_backup import DEFAULT_PASSWORD, generate
from tools.scbackup_large_extract import (
    decrypt_outer_entry,
    extract_nested_zip,
    recover,
    safe_target,
)


def encrypted_fixture(tmp_path: Path) -> Path:
    if shutil.which("zip") is None:
        pytest.skip("local zip command is unavailable")
    archive = tmp_path / "fixture.zip"
    generate(archive, DEFAULT_PASSWORD)
    return archive


def test_safe_path_validation(tmp_path: Path) -> None:
    assert safe_target(tmp_path, "child/file.txt") == tmp_path / "child/file.txt"


@pytest.mark.parametrize("name", ["../escape", "a/../../escape", "/absolute"])
def test_path_traversal_rejection(tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="Unsafe archive path"):
        safe_target(tmp_path, name)


def test_symbolic_link_rejection(tmp_path: Path) -> None:
    nested = tmp_path / "nested.zip"
    info = zipfile.ZipInfo("link")
    info.create_system = 3
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(nested, "w") as archive:
        archive.writestr(info, "target")
    with pytest.raises(ValueError, match="symbolic link"):
        extract_nested_zip(nested, tmp_path / "out")


def test_zipcrypto_decryption_and_nonempty_documents(tmp_path: Path) -> None:
    archive = encrypted_fixture(tmp_path)
    report = recover(archive, tmp_path / "result", False, DEFAULT_PASSWORD.encode())
    names = {entry["name"] for entry in report["outer_entries"]}
    assert "Documents.sczip" in names
    document = tmp_path / "result/recovered/Documents/document.txt"
    assert document.read_text().startswith("synthetic")


def test_wrong_password_and_partial_cleanup(tmp_path: Path) -> None:
    archive = encrypted_fixture(tmp_path)
    with pytest.raises((ValueError, zlib.error)):
        recover(archive, tmp_path / "wrong", True, b"wrong-password")
    assert not list(tmp_path.rglob("*.partial"))


def test_crc_mismatch_detection(tmp_path: Path) -> None:
    archive = encrypted_fixture(tmp_path)
    target = tmp_path / "bad-crc.bin"
    with zipfile.ZipFile(archive) as opened, archive.open("rb") as raw:
        info = opened.getinfo("Documents.sczip")
        info.CRC ^= 1
        with pytest.raises(ValueError, match="CRC mismatch"):
            decrypt_outer_entry(raw, info, DEFAULT_PASSWORD.encode(), target)
    assert not target.exists()
    assert not target.with_name(target.name + ".partial").exists()


def test_empty_nested_zip(tmp_path: Path) -> None:
    nested = tmp_path / "empty.zip"
    with zipfile.ZipFile(nested, "w"):
        pass
    result = extract_nested_zip(nested, tmp_path / "empty-out")
    assert result["files_extracted"] == 0


def test_nested_extraction(tmp_path: Path) -> None:
    nested = tmp_path / "nested.zip"
    with zipfile.ZipFile(nested, "w") as archive:
        archive.writestr("folder/note.txt", "hello")
    result = extract_nested_zip(nested, tmp_path / "nested-out")
    assert result["files_extracted"] == 1
    assert (tmp_path / "nested-out/folder/note.txt").read_text() == "hello"

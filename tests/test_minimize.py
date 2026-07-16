from __future__ import annotations

import shutil
import zipfile
from pathlib import Path

import pytest

from tools.generate_synthetic_backup import DEFAULT_PASSWORD, generate
from tools.scbackup_large_extract import decrypt_outer_entry
from tools.scbackup_minimize import minimize


def test_minimizer_output_integrity(tmp_path: Path) -> None:
    if shutil.which("zip") is None:
        pytest.skip("local zip command is unavailable")
    source = tmp_path / "source.zip"
    output = tmp_path / "minimized.zip"
    generate(source, DEFAULT_PASSWORD)
    report = minimize(source, output, "Documents.sczip")
    assert report["entry"] == "Documents.sczip"
    with zipfile.ZipFile(output) as archive, output.open("rb") as raw:
        infos = archive.infolist()
        assert len(infos) == 1
        recovered = tmp_path / "document-archive.zip"
        decrypt_outer_entry(raw, infos[0], DEFAULT_PASSWORD.encode(), recovered)
    with zipfile.ZipFile(recovered) as nested:
        assert nested.read("document.txt").startswith(b"synthetic document")


def test_minimizer_rejects_symbolic_link(tmp_path: Path) -> None:
    source = tmp_path / "source.zip"
    source.write_bytes(b"unused")
    link = tmp_path / "link.zip"
    try:
        link.symlink_to(source)
    except OSError:
        pytest.skip("symbolic links unavailable")
    with pytest.raises(ValueError, match="symbolic-link"):
        minimize(link, tmp_path / "out.zip", None)


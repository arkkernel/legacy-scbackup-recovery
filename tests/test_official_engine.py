from __future__ import annotations

import os
from pathlib import Path

import pytest


def test_optional_engine_assets_are_explicitly_gated() -> None:
    """Document the opt-in gate without loading or redistributing proprietary assets."""
    engine_js = os.environ.get("SCBACKUP_ENGINE_JS")
    engine_wasm = os.environ.get("SCBACKUP_ENGINE_WASM")
    if not engine_js or not engine_wasm:
        pytest.skip("set SCBACKUP_ENGINE_JS and SCBACKUP_ENGINE_WASM for integration tests")
    assert Path(engine_js).is_file()
    assert Path(engine_wasm).is_file()


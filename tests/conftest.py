"""Shared fixtures: keep the gate signing key out of the real home directory."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolated_gate_key(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DETECTFORGE_GATE_KEY", raising=False)
    key_dir = tmp_path_factory.mktemp("gatekey")
    monkeypatch.setenv("DETECTFORGE_GATE_KEY_FILE", str(key_dir / "gate.key"))

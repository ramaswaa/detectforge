"""Keyed gate attestation and approval signing: tampering and wrong keys are refused."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from detectforge.agent import run_offline_reference
from detectforge.cli import main
from detectforge.guardrails import compute_approval_hash
from detectforge.report import (
    sign_approval_bundle,
    verify_approved_bundle,
    write_approval_bundle,
)
from detectforge.signing import SignatureError, load_gate_key

KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))


@pytest.fixture(scope="module")
def run():
    return run_offline_reference("SCN-01")


def _bundle(tmp_path: Path, run, key: bytes = KEY) -> Path:
    return write_approval_bundle(run, tmp_path / "bundle.json", key=key)


def _edit(path: Path, **changes) -> None:
    data = json.loads(path.read_text())
    data.update(changes)
    path.write_text(json.dumps(data))


def test_round_trip_approve_and_verify(tmp_path: Path, run) -> None:
    path = _bundle(tmp_path, run)
    signed = sign_approval_bundle(path, "soc-lead", key=KEY)
    info = verify_approved_bundle(path, key=KEY)
    assert info["approved_by"] == "soc-lead" == signed["approved_by"]


def test_recomputed_sha256_no_longer_enough(tmp_path: Path, run) -> None:
    """The old attack: edit the YAML and recompute the unkeyed hash."""
    path = _bundle(tmp_path, run)
    data = json.loads(path.read_text())
    weakened = data["sigma_yaml"].replace("condition:", "# weakened\n  condition:", 1)
    _edit(path, sigma_yaml=weakened, approval_hash_sha256=compute_approval_hash(data["scenario_id"], weakened))
    with pytest.raises(SignatureError, match="Gate attestation"):
        sign_approval_bundle(path, "soc-lead", key=KEY)


def test_edited_metrics_refused(tmp_path: Path, run) -> None:
    path = _bundle(tmp_path, run)
    data = json.loads(path.read_text())
    data["replay_metrics"]["false_positive_rate"] = 0.0
    data["replay_metrics"]["combined_recall"] = 0.5
    path.write_text(json.dumps(data))
    with pytest.raises(SignatureError):
        sign_approval_bundle(path, "soc-lead", key=KEY)


def test_wrong_key_refused(tmp_path: Path, run) -> None:
    path = _bundle(tmp_path, run, key=OTHER_KEY)
    with pytest.raises(SignatureError):
        sign_approval_bundle(path, "soc-lead", key=KEY)


def test_unsigned_legacy_bundle_refused(tmp_path: Path, run) -> None:
    path = _bundle(tmp_path, run)
    data = json.loads(path.read_text())
    del data["gate_attestation"]
    path.write_text(json.dumps(data))
    with pytest.raises(SignatureError, match="no HMAC gate attestation"):
        sign_approval_bundle(path, "soc-lead", key=KEY)


def test_double_approval_refused(tmp_path: Path, run) -> None:
    path = _bundle(tmp_path, run)
    sign_approval_bundle(path, "soc-lead", key=KEY)
    with pytest.raises(SignatureError, match="not pending"):
        sign_approval_bundle(path, "someone-else", key=KEY)


def test_forged_approval_fields_refused(tmp_path: Path, run) -> None:
    path = _bundle(tmp_path, run)
    sign_approval_bundle(path, "junior-analyst", key=KEY)
    _edit(path, approved_by="ciso")
    with pytest.raises(SignatureError, match="Approval signature"):
        verify_approved_bundle(path, key=KEY)


def test_self_approved_status_without_signature_refused(tmp_path: Path, run) -> None:
    path = _bundle(tmp_path, run)
    _edit(path, status="HUMAN_APPROVED_READY_FOR_SIEM_PR", approved_by="x", approved_at_utc="now")
    with pytest.raises(SignatureError, match="no approval signature"):
        verify_approved_bundle(path, key=KEY)


def test_pending_bundle_does_not_verify_as_approved(tmp_path: Path, run) -> None:
    path = _bundle(tmp_path, run)
    with pytest.raises(SignatureError, match="not approved"):
        verify_approved_bundle(path, key=KEY)


def test_key_file_created_private_and_stable() -> None:
    key = load_gate_key()
    path = Path(os.environ["DETECTFORGE_GATE_KEY_FILE"])
    assert len(key) == 32
    assert path.stat().st_mode & 0o777 == 0o600
    assert load_gate_key() == key


def test_world_readable_key_file_refused() -> None:
    load_gate_key()
    os.chmod(os.environ["DETECTFORGE_GATE_KEY_FILE"], 0o644)
    with pytest.raises(SignatureError, match="readable by other users"):
        load_gate_key()


def test_short_env_key_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DETECTFORGE_GATE_KEY", "too-short")
    with pytest.raises(SignatureError, match="at least 32 bytes"):
        load_gate_key()


def test_cli_approve_and_verify(
    tmp_path: Path, run, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_approval_bundle(run, tmp_path / "bundle.json")  # default key file
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    env: list[str] = []
    assert main(env + ["approve", "--bundle", str(path), "--approver", "soc-lead"]) == 0
    assert main(env + ["verify", "--bundle", str(path)]) == 0
    _edit(path, approved_by="ciso")
    assert main(env + ["verify", "--bundle", str(path)]) == 2
    assert "INVALID" in capsys.readouterr().out
    assert "OPENAI_API_KEY" not in os.environ  # approve/verify never load model credentials

"""Keyed (HMAC-SHA256) attestations for the gate -> human approval -> deploy chain.

The unkeyed SHA-256 in `compute_approval_hash` only detects accidental edits:
anyone who edits a bundle can recompute it. Here the gate's attestation and the
approval record are HMACs under a secret key, so a bundle whose rule, metrics or
approval fields were edited without the key fails verification.

Limits: HMAC is symmetric, so anyone holding the key can mint attestations, and
`approved_by` is whatever name the key holder typed. Production should use
asymmetric signatures (KMS / Sigstore) with the gate and each approver holding
separate keys, tied to a real identity (signed commits + CODEOWNERS).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any

KEY_ENV = "DETECTFORGE_GATE_KEY"
KEY_FILE_ENV = "DETECTFORGE_GATE_KEY_FILE"
DEFAULT_KEY_FILE = Path.home() / ".config" / "detectforge" / "gate.key"
MIN_KEY_BYTES = 32

GATE_DOMAIN = "detectforge/gate-attestation/v1"
APPROVAL_DOMAIN = "detectforge/human-approval/v1"
ALG = "HMAC-SHA256"

# Bundle fields the gate attests to. Editing any of them invalidates the bundle.
GATE_SIGNED_FIELDS: tuple[str, ...] = (
    "scenario_id",
    "approval_hash_sha256",
    "model",
    "mode",
    "rule_id",
    "rule_title",
    "log_source",
    "mitre_techniques",
    "sigma_yaml",
    "replay_metrics",
    "generated_at_utc",
)
APPROVAL_SIGNED_FIELDS: tuple[str, ...] = ("approved_by", "approved_at_utc")


class SignatureError(ValueError):
    """A bundle's attestation or approval record failed verification."""


def _decode_key(raw: str) -> bytes:
    raw = raw.strip()
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        key = raw.encode("utf-8")
    if len(key) < MIN_KEY_BYTES:
        raise SignatureError(f"Gate key must be at least {MIN_KEY_BYTES} bytes.")
    return key


def load_gate_key(create: bool = True) -> bytes:
    """Return the signing key from $DETECTFORGE_GATE_KEY, or a 0600 key file.

    The key file is $DETECTFORGE_GATE_KEY_FILE or ~/.config/detectforge/gate.key.
    It is created with a fresh random key on first use when `create` is true.
    """
    env_value = os.environ.get(KEY_ENV)
    if env_value:
        return _decode_key(env_value)
    path = Path(os.environ.get(KEY_FILE_ENV) or DEFAULT_KEY_FILE).expanduser()
    if path.is_file():
        if path.stat().st_mode & 0o077:
            raise SignatureError(f"Gate key file {path} is readable by other users; chmod 600 it.")
        return _decode_key(path.read_text(encoding="utf-8"))
    if not create:
        raise SignatureError(f"No gate key: set ${KEY_ENV} or create {path}.")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key_hex = secrets.token_hex(MIN_KEY_BYTES)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(key_hex + "\n")
    return bytes.fromhex(key_hex)


def key_id(key: bytes) -> str:
    """Short public fingerprint of a key, so verifiers can tell which key signed."""
    return hashlib.sha256(b"detectforge/key-id\n" + key).hexdigest()[:16]


def _mac(key: bytes, domain: str, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hmac.new(key, f"{domain}\n{canonical}".encode("utf-8"), hashlib.sha256).hexdigest()


def _signed_view(bundle: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    missing = [f for f in fields if f not in bundle]
    if missing:
        raise SignatureError(f"Bundle is missing signed fields: {missing}")
    return {f: bundle[f] for f in fields}


def attest_bundle(bundle: dict[str, Any], key: bytes) -> dict[str, Any]:
    """Gate side: add a `gate_attestation` HMAC over GATE_SIGNED_FIELDS."""
    bundle["gate_attestation"] = {
        "alg": ALG,
        "key_id": key_id(key),
        "signed_fields": list(GATE_SIGNED_FIELDS),
        "mac": _mac(key, GATE_DOMAIN, _signed_view(bundle, GATE_SIGNED_FIELDS)),
    }
    return bundle


def _check(expected: str, given: Any, what: str) -> None:
    if not isinstance(given, str) or not hmac.compare_digest(expected, given):
        raise SignatureError(f"{what} does not verify: bundle was edited, or signed with another key.")


def verify_gate_attestation(bundle: dict[str, Any], key: bytes) -> None:
    """Raise SignatureError unless the gate attestation verifies under `key`."""
    att = bundle.get("gate_attestation")
    if not isinstance(att, dict) or att.get("alg") != ALG:
        raise SignatureError("Bundle has no HMAC gate attestation (unsigned or legacy bundle).")
    if att.get("signed_fields") != list(GATE_SIGNED_FIELDS):
        raise SignatureError("Gate attestation covers an unexpected field set.")
    _check(_mac(key, GATE_DOMAIN, _signed_view(bundle, GATE_SIGNED_FIELDS)), att.get("mac"), "Gate attestation")


def _approval_payload(bundle: dict[str, Any]) -> dict[str, Any]:
    payload = _signed_view(bundle, APPROVAL_SIGNED_FIELDS)
    payload["gate_mac"] = bundle["gate_attestation"]["mac"]
    return payload


def sign_approval(bundle: dict[str, Any], key: bytes) -> dict[str, Any]:
    """Approver side: bind approver + time to the gate attestation."""
    bundle["approval_signature"] = {
        "alg": ALG,
        "key_id": key_id(key),
        "mac": _mac(key, APPROVAL_DOMAIN, _approval_payload(bundle)),
    }
    return bundle


def verify_approval(bundle: dict[str, Any], key: bytes) -> None:
    """Deploy side: raise SignatureError unless gate attestation and approval both verify."""
    verify_gate_attestation(bundle, key)
    sig = bundle.get("approval_signature")
    if not isinstance(sig, dict) or sig.get("alg") != ALG:
        raise SignatureError("Bundle has no approval signature.")
    _check(_mac(key, APPROVAL_DOMAIN, _approval_payload(bundle)), sig.get("mac"), "Approval signature")

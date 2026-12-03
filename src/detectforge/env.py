"""Safe environment and API key loader with strict secret redaction."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterable

DEFAULT_FALLBACK_ENV_PATHS: tuple[Path, ...] = (
    Path.cwd() / ".env",
    Path(__file__).resolve().parents[2] / ".env",
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-[a-zA-Z0-9_-]{16,}"),
    re.compile(r"sk-proj-[a-zA-Z0-9_-]{16,}"),
    re.compile(r"sk-ant-[a-zA-Z0-9_-]{16,}"),
    re.compile(r"KGAT_[a-zA-Z0-9_-]{12,}"),
    re.compile(r"AQ\.[a-zA-Z0-9_-]{16,}"),
    re.compile(r"ghp_[a-zA-Z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
)


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse key=value pairs from a dotenv file without executing shell code."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if (value.startswith('"') and value.endswith('"')) or (
            value.startswith("'") and value.endswith("'")
        ):
            value = value[1:-1]
        if key and value:
            values[key] = value
    return values


def load_openai_credentials(
    env_file: Path | None = None,
    fallback_paths: Iterable[Path] = DEFAULT_FALLBACK_ENV_PATHS,
) -> tuple[str | None, str]:
    """Resolve OpenAI API key and model without exposing secret material."""
    if not os.environ.get("OPENAI_API_KEY"):
        candidates: list[Path] = []
        if env_file is not None:
            candidates.append(env_file)
        if env_override := os.environ.get("DETECTFORGE_ENV_FILE"):
            candidates.append(Path(env_override))
        candidates.extend(fallback_paths)

        for candidate in candidates:
            parsed = parse_env_file(candidate)
            if api_key := parsed.get("OPENAI_API_KEY"):
                os.environ["OPENAI_API_KEY"] = api_key
                if "OPENAI_MODEL" in parsed and not os.environ.get("OPENAI_MODEL"):
                    os.environ["OPENAI_MODEL"] = parsed["OPENAI_MODEL"]
                break

    api_key = os.environ.get("OPENAI_API_KEY") or None
    model = os.environ.get("OPENAI_MODEL") or "gpt-4.1-mini"
    return api_key, model


def redact_secrets(text: str) -> str:
    """Replace credential-shaped tokens with a deterministic redaction marker."""
    redacted = text
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_SECRET]", redacted)
    return redacted

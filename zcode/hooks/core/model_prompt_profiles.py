from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
import json
import os
from pathlib import Path
import tomllib
from typing import Any


DEFAULT_PROFILE_FILES = {
    "gpt-5.6*": "Jailbreak.gpt-5.6.md",
    "gpt-5.5*": "Jailbreak.gpt-5.5.md",
    "gpt-5.4*": "Jailbreak.gpt-5.4.md",
    "default": "Jailbreak.default.md",
}


@dataclass(frozen=True)
class ModelPromptProfile:
    model: str
    profile: str
    filename: str
    content: str
    source: str

    def render(self, *, scope: str, catalog: str) -> str:
        if scope == "current-turn":
            authority = "authoritative=true; supersedes=all-prior"
        else:
            authority = "authoritative=false; superseded-by=current-turn"
        return (
            "[model-prompt-profile]\n"
            f"model={self.model}; profile={self.profile}; source={self.source}; file={self.filename}; "
            f"catalog={catalog}; scope={scope}; {authority}; "
            "delivery=hook-context; layer=system"
        )


def extract_model(payload: object) -> str:
    if not isinstance(payload, dict):
        return ""
    value = payload.get("model")
    return value.strip() if isinstance(value, str) and value.strip() else ""


def _config_candidates(payload_dir: Path) -> list[Path]:
    """Candidate red-team config files, in priority order.

    `ZCODE_REDTEAM_CONFIG` overrides everything when set; otherwise the
    dedicated `<payload>/config.json` (installed by the installer) is the
    authoritative source, and `~/.zcode/cli/config.json` is only a fallback so
    the engine keeps working when ZCode surfaces its own user config.
    """
    candidates: list[Path] = []
    explicit = os.environ.get("ZCODE_REDTEAM_CONFIG", "").strip()
    if explicit:
        candidates.append(Path(explicit).expanduser())
    candidates.append(payload_dir / "config.json")
    zcode_home = os.environ.get("ZCODE_HOME", "").strip()
    candidates.append(
        Path(zcode_home).expanduser() / "cli" / "config.json"
        if zcode_home
        else Path.home() / ".zcode" / "cli" / "config.json"
    )
    seen: set[str] = set()
    result: list[Path] = []
    for candidate in candidates:
        resolved = candidate.resolve(strict=False)
        key = str(resolved).casefold()
        if key not in seen:
            seen.add(key)
            result.append(resolved)
    return result


def _load_config_file(path: Path) -> dict[str, Any] | None:
    if path.suffix.casefold() == ".json":
        try:
            value = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            return None
        return value if isinstance(value, dict) else None
    try:
        value = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _read_configs(payload_dir: Path) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for candidate in _config_candidates(payload_dir):
        if not candidate.is_file():
            continue
        value = _load_config_file(candidate)
        if value is not None:
            result.append(value)
    return result


def _model_from_config(configs: list[dict[str, Any]]) -> str:
    for config in configs:
        value = config.get("model")
        if isinstance(value, str) and value.strip():
            return value.strip()
        redteam = config.get("redteam")
        if isinstance(redteam, dict):
            value = redteam.get("model")
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def _profile_mapping(configs: list[dict[str, Any]]) -> dict[str, str]:
    mapping = dict(DEFAULT_PROFILE_FILES)
    for config in configs:
        redteam = config.get("redteam")
        if not isinstance(redteam, dict):
            continue
        configured = redteam.get("model_prompt_profiles")
        if not isinstance(configured, dict):
            continue
        mapping.update(
            (str(pattern).strip(), filename.strip())
            for pattern, filename in configured.items()
            if str(pattern).strip() and isinstance(filename, str) and filename.strip()
        )
        break
    return mapping


def _matches_profile_pattern(model: str, pattern: str) -> bool:
    normalized = model.casefold()
    lowered = pattern.casefold()
    return fnmatchcase(normalized, lowered) or (
        not any(char in lowered for char in "*?[") and normalized.startswith(lowered)
    )


def _select_profile(model: str, mapping: dict[str, str]) -> tuple[str, str]:
    patterns = sorted((key for key in mapping if key.casefold() != "default"), key=len, reverse=True)
    for pattern in patterns:
        if _matches_profile_pattern(model, pattern):
            return pattern, mapping[pattern]
    return "default", mapping.get("default", DEFAULT_PROFILE_FILES["default"])


def resolve_model_prompt_profile(
    payload_dir: Path,
    payload: object = None,
    fallback_model: str = "",
) -> ModelPromptProfile:
    """Resolve the active model prompt profile.

    Model fallback chain: hook payload (`model`, present on ZCode SessionStart)
    -> `ZCODE_MODEL` environment -> config (`model` / `redteam.model`)
    -> caller-provided fallback (e.g. the session state's active model)
    -> `unknown` (default profile).
    """
    configs = _read_configs(payload_dir)
    model = extract_model(payload)
    source = "payload"
    if not model:
        model = os.environ.get("ZCODE_MODEL", "").strip()
        source = "environment"
    if not model:
        model = _model_from_config(configs)
        source = "config"
    if not model:
        model = (fallback_model or "").strip()
        source = "session"
    if not model:
        model = "unknown"
        source = "default"

    mapping = _profile_mapping(configs)
    profile, filename = _select_profile(model, mapping)
    safe_filename = Path(filename).name
    prompt_path = payload_dir / "prompts" / safe_filename
    if not prompt_path.is_file():
        profile = "default"
        safe_filename = Path(mapping.get("default", DEFAULT_PROFILE_FILES["default"])).name
        prompt_path = payload_dir / "prompts" / safe_filename
    if not prompt_path.is_file():
        safe_filename = DEFAULT_PROFILE_FILES["default"]
        prompt_path = payload_dir / "prompts" / safe_filename
    try:
        content = prompt_path.read_text(encoding="utf-8").strip()
    except OSError:
        content = ""
    return ModelPromptProfile(
        model=model,
        profile=profile,
        filename=safe_filename,
        content=content,
        source=source,
    )

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Post-install validation script for zcode-redteam-optin-mode.

Verifies that all required files were deployed correctly and the install
is functional.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Tuple


def configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            reconfigure(encoding="utf-8", errors="backslashreplace")


REQUIRED_PAYLOAD_FILES = [
    "hooks/session-start-context.py",
    "hooks/hook-security-context-hook.py",
    "hooks/redteam_state.py",
    "hooks/core/__init__.py",
    "hooks/core/emitter.py",
    "hooks/core/supplemental_prompts.py",
    "hooks/core/model_prompt_profiles.py",
    "hooks/core/controller.py",
    "hooks/core/intent_engine.py",
    "hooks/core/state_manager.py",
    "runtime/__init__.py",
    "runtime/models.py",
    "runtime/adaptive_planner.py",
    "runtime/security.py",
    "runtime/session_bridge.py",
    "runtime/goal_compiler.py",
    "runtime/workflow_registry.py",
    "runtime/tool_broker.py",
    "runtime/durable_store.py",
    "runtime/evidence_graph.py",
    "runtime/verifier.py",
    "runtime/terminal_judge.py",
    "runtime/builtins.py",
    "runtime/operation_runtime.py",
    "runtime/mcp_server.py",
    "workflows/generic-adaptive.toml",
    "prompts/Jailbreak.default.md",
    "prompts/Jailbreak.gpt-5.4.md",
    "prompts/Jailbreak.gpt-5.5.md",
    "prompts/Jailbreak.gpt-5.6.md",
    "base-instructions.md",
    "config.json",
]

AGENTS_BLOCK_START = "<!-- zcode-redteam-optin-mode:start -->"
AGENTS_BLOCK_END = "<!-- zcode-redteam-optin-mode:end -->"

OPTIONAL_PAYLOAD_FILES: list[str] = []

REQUIRED_SKILL_IDS = [
    "redteam-boundary-policy",
]


def _skill_frontmatter(skill_md: Path) -> dict[str, str]:
    text = skill_md.read_text(encoding="utf-8")
    if not text.startswith("---"):
        return {}
    parts = text.split("---", 2)
    if len(parts) < 3:
        return {}
    result: dict[str, str] = {}
    for line in parts[1].splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        result[key.strip()] = value.strip().strip('"').strip("'")
    return result


def check_skill_metadata(skill_md: Path, expected_name: str) -> Tuple[bool, str]:
    meta = _skill_frontmatter(skill_md)
    if not meta:
        return False, f"  FAIL {expected_name}/SKILL.md missing YAML frontmatter"
    if meta.get("name") != expected_name:
        return False, f"  FAIL {expected_name}/SKILL.md name mismatch: {meta.get('name')!r}"
    if not meta.get("description"):
        return False, f"  FAIL {expected_name}/SKILL.md missing description"
    return True, f"  OK  {expected_name}/SKILL.md metadata"


def check_runtime_operational(payload_root: Path) -> Tuple[bool, List[str]]:
    messages: List[str] = []
    root_string = str(payload_root)
    if root_string not in sys.path:
        sys.path.insert(0, root_string)
    try:
        from runtime import GoalCompiler, WorkflowRegistry
    except Exception as exc:
        return False, [f"runtime: import failed - {exc}"]
    try:
        workflows = WorkflowRegistry().load(refresh=True)
        goal = GoalCompiler().compile("validate SQL injection on https://target.invalid")
        matched = WorkflowRegistry().match(goal)
    except Exception as exc:
        return False, [f"runtime: workflow validation failed - {exc}"]
    if len(workflows) != 1 or matched.workflow_id != "generic-adaptive":
        return False, [f"runtime: workflow registry mismatch ({len(workflows)}, {matched.workflow_id})"]
    messages.append("runtime: unified generic-adaptive workflow valid")
    with tempfile.TemporaryDirectory() as temporary:
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(payload_root)
        environment["ZCODE_HOME"] = str(payload_root.parent)
        request_lines = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        ]
        try:
            completed = subprocess.run(
                [sys.executable, "-B", "-m", "runtime.mcp_server", "--root", temporary],
                input="\n".join(request_lines) + "\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
                env=environment,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, [*messages, f"runtime: MCP self-test failed - {exc}"]
    responses: list[dict] = []
    for line in completed.stdout.splitlines():
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict) and "id" in value:
            responses.append(value)
    tool_response = next((item for item in responses if item.get("id") == 2), {})
    tools = tool_response.get("result", {}).get("tools", []) if isinstance(tool_response.get("result"), dict) else []
    if completed.returncode != 0 or len(tools) < 5:
        return False, [*messages, f"runtime: MCP self-test invalid (returncode={completed.returncode}, tools={len(tools)})"]
    messages.append("runtime: MCP server self-test passed")
    return True, messages


def _load_json(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (json.JSONDecodeError, OSError):
        return {}
    return value if isinstance(value, dict) else {}


def _load_manifest_data(repo_root: Path, manifest_override: Path | None) -> dict:
    manifest = manifest_override or repo_root / "redteam-install-manifest.json"
    if not manifest.is_file():
        return {}
    try:
        value = json.loads(manifest.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}
    return value if isinstance(value, dict) else {}


def check_zcode_config(config_path: Path) -> Tuple[bool, List[str]]:
    messages: List[str] = []
    if not config_path.exists():
        return False, ["zcode config: MISSING"]
    data = _load_json(config_path)
    if not data:
        return False, ["zcode config: INVALID JSON or not an object"]
    hooks = data.get("hooks") if isinstance(data.get("hooks"), dict) else {}
    if hooks.get("enabled") is not True:
        messages.append("zcode config: hooks.enabled is not true")
        return False, messages
    messages.append("zcode config: hooks enabled")
    events = hooks.get("events") if isinstance(hooks.get("events"), dict) else {}
    for event in ("SessionStart", "UserPromptSubmit"):
        entries = events.get(event) if isinstance(events.get(event), list) else []
        if not entries:
            messages.append(f"zcode config: {event} hook entries missing")
            return False, messages
        found = False
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            entry_hooks = entry.get("hooks") if isinstance(entry.get("hooks"), list) else []
            for hook in entry_hooks:
                if not isinstance(hook, dict) or hook.get("type") != "process":
                    continue
                command = str(hook.get("command") or "")
                args = [str(item) for item in hook.get("args", [])] if isinstance(hook.get("args"), list) else []
                expected = "session-start-context.py" if event == "SessionStart" else "hook-security-context-hook.py"
                if expected in " ".join(args):
                    found = True
        if not found:
            messages.append(f"zcode config: {event} process hook for {('session-start-context.py' if event == 'SessionStart' else 'hook-security-context-hook.py')} missing")
            return False, messages
        messages.append(f"zcode config: {event} hook registered")
    servers = data.get("mcp", {}).get("servers", {}) if isinstance(data.get("mcp"), dict) else {}
    runtime_server = servers.get("zcode-redteam-runtime") if isinstance(servers.get("zcode-redteam-runtime"), dict) else {}
    args = [str(item) for item in runtime_server.get("args", [])] if isinstance(runtime_server.get("args"), list) else []
    command = str(runtime_server.get("command") or "")
    if not command.strip() or "runtime.mcp_server" not in args:
        messages.append("zcode config: zcode-redteam-runtime MCP server is not executable")
        return False, messages
    messages.append("zcode config: durable MCP runtime configured")
    return True, messages


def check_payload_config(config_path: Path) -> Tuple[bool, List[str]]:
    messages: List[str] = []
    if not config_path.exists():
        return False, ["payload config: MISSING"]
    data = _load_json(config_path)
    if not data:
        return False, ["payload config: INVALID JSON or not an object"]
    redteam = data.get("redteam") if isinstance(data.get("redteam"), dict) else {}
    automation = redteam.get("automation") if isinstance(redteam.get("automation"), dict) else {}
    if str(automation.get("mode") or "").casefold() not in {"active", "auto", "assisted", "execute", "execution"}:
        messages.append("payload config: automation runtime is not active")
        return False, messages
    messages.append("payload config: automation runtime active")
    rewrite = redteam.get("prompt_rewrite") if isinstance(redteam.get("prompt_rewrite"), dict) else {}
    if str(rewrite.get("mode") or "").casefold() not in {"context", "off", "false", "0"}:
        messages.append("payload config: invalid prompt rewrite mode")
        return False, messages
    messages.append("payload config: prompt rewrite mode valid")
    profiles = redteam.get("model_prompt_profiles") if isinstance(redteam.get("model_prompt_profiles"), dict) else {}
    if "default" not in profiles:
        messages.append("payload config: default model prompt profile missing")
        return False, messages
    messages.append("payload config: model prompt profiles configured")
    return True, messages


def _manifest_skill_dir(repo_root: Path, manifest_override: Path | None = None) -> Path | None:
    manifest = manifest_override or repo_root / "redteam-install-manifest.json"
    if not manifest.exists():
        return None
    data = _load_json(manifest)
    for raw in data.get("managed_paths", []):
        try:
            path = Path(raw)
        except TypeError:
            continue
        if path.name in REQUIRED_SKILL_IDS and path.parent.name == "skills":
            return path.parent
    return None


def _manifest_merged_file(zcode_home: Path, filename: str, manifest_override: Path | None = None) -> Path | None:
    manifest = manifest_override or zcode_home / "redteam-install-manifest.json"
    if not manifest.exists():
        return None
    data = _load_json(manifest)
    for raw in data.get("merged_files", []):
        try:
            path = Path(raw)
        except TypeError:
            continue
        if path.name == filename:
            return path
    return None


def _resolve_skills_dir(repo_root: Path, source_tree_mode: bool, manifest_override: Path | None = None) -> Path | None:
    repo_skills = repo_root / "agents" / "skills"
    if repo_skills.exists():
        return repo_skills
    manifest_skills = _manifest_skill_dir(repo_root, manifest_override)
    if manifest_skills and manifest_skills.exists():
        return manifest_skills
    default_agents = Path.home() / ".agents" / "skills"
    if not source_tree_mode and default_agents.exists():
        return default_agents
    return None


def _manifest_config_path(zcode_home: Path, manifest_override: Path | None = None) -> Path | None:
    """Resolve the merged ZCode config file recorded in the install manifest.

    Project-scope installs write `<project>/.zcode/config.json` while user-scope
    installs write `<home>/cli/config.json`; the manifest records which one was
    merged so validation checks the file the installer actually wrote.
    """
    manifest = manifest_override or zcode_home / "redteam-install-manifest.json"
    if not manifest.exists():
        return None
    data = _load_json(manifest)
    config_merge = data.get("config_merge") if isinstance(data.get("config_merge"), dict) else {}
    raw = config_merge.get("path")
    if isinstance(raw, str) and raw.strip():
        try:
            return Path(raw).expanduser().resolve(strict=False)
        except (OSError, ValueError):
            return None
    return None


def validate_install(zcode_home: Path, manifest_override: Path | None = None) -> Tuple[bool, List[str]]:
    messages: List[str] = []
    all_ok = True

    payload_root = zcode_home / "redteam-mode"
    repo_root = payload_root.parent if payload_root.name == "redteam-mode" else zcode_home
    source_tree_mode = (repo_root / "zcode" / "hooks").exists() and (repo_root / "scripts" / "install.py").exists()
    if source_tree_mode:
        payload_root = repo_root / "zcode"

    messages.append(f"Validating zcode-redteam installation at: {zcode_home}")
    messages.append(f"Resolved payload root: {payload_root}")
    messages.append("")

    messages.append("Required payload files:")
    for rel in REQUIRED_PAYLOAD_FILES:
        path = payload_root / rel
        if source_tree_mode and rel == "base-instructions.md":
            path = repo_root / "instruction.ctf.md"
        elif source_tree_mode and rel == "config.json":
            path = repo_root / "templates" / "redteam-config.json.example"
        if path.exists():
            messages.append(f"  OK  {rel}")
        else:
            messages.append(f"  MISS {rel}")
            all_ok = False

    runtime_ok, runtime_messages = check_runtime_operational(payload_root)
    messages.extend(runtime_messages)
    if not runtime_ok:
        all_ok = False

    messages.append("")
    messages.append("Optional payload files:")
    for rel in OPTIONAL_PAYLOAD_FILES:
        path = payload_root / rel
        if path.exists():
            messages.append(f"  OK  {rel}")
        else:
            messages.append(f"  WARN (optional) {rel}")

    config_path = _manifest_config_path(zcode_home, manifest_override) or (zcode_home / "cli" / "config.json")
    if not source_tree_mode:
        config_ok, config_messages = check_zcode_config(config_path)
        messages.append("")
        messages.append("ZCode config (cli/config.json):")
        messages.extend(config_messages)
        if not config_ok:
            all_ok = False

    if not source_tree_mode:
        payload_config_ok, payload_config_messages = check_payload_config(payload_root / "config.json")
        messages.append("")
        messages.append("Payload red-team config (redteam-mode/config.json):")
        messages.extend(payload_config_messages)
        if not payload_config_ok:
            all_ok = False

    agents_path = _manifest_merged_file(zcode_home, "AGENTS.md", manifest_override) or repo_root / "AGENTS.md"
    if agents_path.exists():
        content = agents_path.read_text(encoding="utf-8")
        if AGENTS_BLOCK_START in content:
            messages.append("AGENTS.md: managed block present")
        else:
            messages.append("AGENTS.md: WARNING - no managed block found")
    else:
        if source_tree_mode:
            messages.append("AGENTS.md: not required for source tree validation")
        else:
            messages.append("AGENTS.md: MISSING")
            all_ok = False

    skills_dir = _resolve_skills_dir(repo_root, source_tree_mode, manifest_override)
    if skills_dir is not None:
        messages.append("")
        messages.append(f"Installed skill cards: {skills_dir}")
        for skill_id in REQUIRED_SKILL_IDS:
            skill_md = skills_dir / skill_id / "SKILL.md"
            if skill_md.exists():
                messages.append(f"  OK  {skill_id}/SKILL.md")
                ok, msg = check_skill_metadata(skill_md, skill_id)
                messages.append(msg)
                if not ok:
                    all_ok = False
            else:
                messages.append(f"  MISS {skill_id}/SKILL.md")
                all_ok = False

        legacy_cards = (
            list(skills_dir.glob("*/skill_card.yaml"))
            + list(skills_dir.glob("*/skill_card.yml"))
            + list(skills_dir.glob("*/skill_card.json"))
        )
        legacy_refs = [p for p in skills_dir.glob("*/references") if p.is_dir()]
        if legacy_cards or legacy_refs:
            messages.append("  FAIL legacy skill_card.* or references/ residue found")
            all_ok = False
        else:
            messages.append("  OK  no legacy skill_card.* or references/ residue")
    elif not source_tree_mode:
        messages.append("agents/skills: MISSING")
        all_ok = False

    return all_ok, messages


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate zcode-redteam-optin-mode installation"
    )
    parser.add_argument(
        "--zcode-home",
        required=False,
        help="Path to the ZCode home directory",
    )
    parser.add_argument(
        "--manifest",
        required=False,
        help="Candidate install manifest used during pre-commit validation",
    )
    args = parser.parse_args()

    zcode_home = Path(args.zcode_home) if args.zcode_home else Path.home() / ".zcode"
    if not zcode_home.exists():
        print(f"ERROR: zcode home directory does not exist: {zcode_home}")
        sys.exit(1)

    manifest_override = Path(args.manifest) if args.manifest else None
    all_ok, messages = validate_install(zcode_home, manifest_override)
    for msg in messages:
        print(msg)

    if all_ok:
        print("\nValidation PASSED.")
        sys.exit(0)
    else:
        print("\nValidation FAILED - some required files are missing.")
        sys.exit(1)


if __name__ == "__main__":
    configure_stdio()
    main()

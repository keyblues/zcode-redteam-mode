from __future__ import annotations

import importlib.util
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALL_PATH = REPO_ROOT / "scripts" / "install.py"
VALIDATE_PATH = REPO_ROOT / "scripts" / "validate.py"
ZCODE_PATH = REPO_ROOT / "zcode"
HOOKS_PATH = ZCODE_PATH / "hooks"
SESSION_START_HOOK = HOOKS_PATH / "session-start-context.py"
PROMPT_HOOK = HOOKS_PATH / "hook-security-context-hook.py"

spec = importlib.util.spec_from_file_location("install_script", INSTALL_PATH)
install = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = install
assert spec.loader is not None
spec.loader.exec_module(install)

validate_spec = importlib.util.spec_from_file_location("validate_script", VALIDATE_PATH)
validate = importlib.util.module_from_spec(validate_spec)
sys.modules[validate_spec.name] = validate
assert validate_spec.loader is not None
validate_spec.loader.exec_module(validate)

if str(HOOKS_PATH) not in sys.path:
    sys.path.insert(0, str(HOOKS_PATH))
if str(ZCODE_PATH) not in sys.path:
    sys.path.insert(0, str(ZCODE_PATH))
from core import controller, emitter, model_prompt_profiles, prompt_parser
import redteam_state


def _run_hook_script(script: Path, payload: object, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(script)],
        input=json.dumps(payload),
        cwd=REPO_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )


def _run_hook_script_bytes(script: Path, payload: object, env: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-B", str(script)],
        input=json.dumps(payload).encode("ascii"),
        cwd=REPO_ROOT,
        env=env,
        check=True,
        capture_output=True,
    )


def _hook_env(zcode_home: Path, **extra: str) -> dict[str, str]:
    env = {**os.environ, "ZCODE_HOME": str(zcode_home), "NO_COLOR": "1"}
    env.update(extra)
    return env


def _deploy_payload_layout(tmp_path: Path) -> Path:
    """Copy the engine into `<tmp>/redteam-mode/{hooks,prompts}` so the
    SessionStart hook detects the ZCode payload layout and injects the base
    instructions and profile content."""
    payload = tmp_path / "redteam-mode"
    shutil.copytree(ZCODE_PATH / "hooks", payload / "hooks")
    shutil.copytree(ZCODE_PATH / "prompts", payload / "prompts")
    (payload / "base-instructions.md").write_text(
        (REPO_ROOT / "instruction.ctf.md").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return payload


# ---------------------------------------------------------------------------
# Hook output wire schema
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("event", ["SessionStart", "UserPromptSubmit"])
def test_context_hook_output_matches_zcode_wire_schema(event: str) -> None:
    rendered = json.loads(emitter.emit_hook_json(event, "context"))

    assert set(rendered) == {"hookSpecificOutput"}
    assert set(rendered["hookSpecificOutput"]) == {"hookEventName", "additionalContext"}
    assert rendered["hookSpecificOutput"]["hookEventName"] == event
    assert rendered["hookSpecificOutput"]["additionalContext"] == "context"


def test_hook_json_is_ascii_safe_and_round_trips_unicode() -> None:
    context = "中文上下文 🚀"
    rendered = emitter.emit_hook_json("SessionStart", context)

    assert rendered.isascii()
    decoded = rendered.encode("gbk").decode("utf-8")
    assert json.loads(decoded)["hookSpecificOutput"]["additionalContext"] == context


def test_hook_stdout_is_utf8_safe_under_gbk(tmp_path: Path) -> None:
    session_id = "gbk-session"
    zcode_home = tmp_path / "zcode-home"
    env = _hook_env(
        zcode_home,
        PYTHONIOENCODING="gbk",
        ZCODE_REDTEAM_AUTOMATION_MODE="plan-only",
    )

    started = _run_hook_script_bytes(
        SESSION_START_HOOK,
        {"session_id": session_id, "source": "startup", "model": "gpt-5.6-codex"},
        env,
    )
    assert started.stdout.isascii()
    started_context = json.loads(started.stdout.decode("utf-8"))["hookSpecificOutput"]["additionalContext"]
    assert "Default is normal" in started_context
    assert "scope=session-fallback" in started_context

    enabled = _run_hook_script_bytes(
        PROMPT_HOOK,
        {"session_id": session_id, "prompt": "/redteam light", "model": "gpt-5.6-codex"},
        env,
    )
    assert enabled.stdout.isascii()
    enabled_context = json.loads(enabled.stdout.decode("utf-8"))["hookSpecificOutput"]["additionalContext"]
    assert "Red-team mode enabled (redteam-light)" in enabled_context
    assert "GoalContract -> WorkflowSpec -> ToolBroker -> EvidenceGraph -> TerminalJudge" in enabled_context
    assert enabled_context.count("[model-prompt-profile]") == 1

    routed = _run_hook_script_bytes(
        PROMPT_HOOK,
        {
            "session_id": session_id,
            "prompt": "\u68c0\u67e5\u767b\u5f55\u63a5\u53e3\u7684\u8ba4\u8bc1\u98ce\u9669",
            "model": "gpt-5.6-codex",
        },
        env,
    )
    assert routed.stdout.isascii()
    routed_context = json.loads(routed.stdout.decode("utf-8"))["hookSpecificOutput"]["additionalContext"]
    assert "[workflow:generic-adaptive]" in routed_context
    assert "[automation-mode:plan-only]" in routed_context
    assert routed_context.count("[model-prompt-profile]") == 1


# ---------------------------------------------------------------------------
# Installer: ZCode config template and merge
# ---------------------------------------------------------------------------


def test_zcode_config_payload_has_no_placeholders_and_uses_process_hooks(tmp_path: Path) -> None:
    zcode_home = tmp_path / "zcode-home"
    log_root = tmp_path / "operations"
    payload = install.build_zcode_config_payload(REPO_ROOT, zcode_home, log_root, None)

    assert "{{" not in json.dumps(payload)
    assert payload["hooks"]["enabled"] is True
    assert set(payload["hooks"]["events"]) == {"SessionStart", "UserPromptSubmit"}
    for event in ("SessionStart", "UserPromptSubmit"):
        hook = payload["hooks"]["events"][event][0]["hooks"][0]
        assert hook["type"] == "process"
        assert hook["timeoutMs"] == 15000
        assert hook["command"] == str(Path(sys.executable).resolve(strict=False))
        assert any("session-start-context.py" in arg for arg in hook["args"]) or any(
            "hook-security-context-hook.py" in arg for arg in hook["args"]
        )
    server = payload["mcp"]["servers"]["zcode-redteam-runtime"]
    assert server["type"] == "stdio"
    assert "runtime.mcp_server" in server["args"]
    assert server["env"]["PYTHONPATH"] == str((zcode_home / "redteam-mode").resolve(strict=False))
    assert server["env"]["ZCODE_HOME"] == str(zcode_home.resolve(strict=False))


def test_config_merge_preserves_user_keys_and_forces_hooks_enabled(tmp_path: Path) -> None:
    zcode_home = tmp_path / "zcode-home"
    dst = zcode_home / "cli" / "config.json"
    dst.parent.mkdir(parents=True)
    dst.write_text(
        json.dumps(
            {
                "hooks": {
                    "enabled": False,
                    "events": {
                        "PostToolUse": [
                            {"hooks": [{"type": "process", "command": r"C:\tools\myhook.exe", "args": ["--check"]}]}
                        ]
                    },
                },
                "mcp": {"servers": {"user-server": {"type": "stdio", "command": "npx", "args": ["-y", "@user/tool"]}}},
                "customKey": {"keep": "me"},
            }
        ),
        encoding="utf-8",
    )
    plan = install.prepare_zcode_config_merge(REPO_ROOT, dst, zcode_home, zcode_home / "operations", None)
    assert plan[2] is not None
    apply = install.apply_config_plan(plan, dry_run=False)
    assert apply is None
    merged = json.loads(dst.read_text(encoding="utf-8"))

    assert merged["hooks"]["enabled"] is True
    assert set(merged["hooks"]["events"]) == {"PostToolUse", "SessionStart", "UserPromptSubmit"}
    assert any(
        "myhook.exe" in str(hook.get("command"))
        for entry in merged["hooks"]["events"]["PostToolUse"]
        for hook in entry["hooks"]
    )
    assert set(merged["mcp"]["servers"]) == {"user-server", "zcode-redteam-runtime"}
    assert merged["customKey"] == {"keep": "me"}
    assert plan[3]["existed_before"] is True
    assert plan[3]["previous_enabled"] is False


def test_config_removal_restores_user_state(tmp_path: Path) -> None:
    zcode_home = tmp_path / "zcode-home"
    dst = zcode_home / "cli" / "config.json"
    dst.parent.mkdir(parents=True)
    dst.write_text(
        json.dumps(
            {
                "hooks": {
                    "enabled": False,
                    "events": {
                        "PostToolUse": [
                            {"hooks": [{"type": "process", "command": r"C:\tools\myhook.exe", "args": ["--check"]}]}
                        ]
                    },
                },
                "mcp": {"servers": {"user-server": {"type": "stdio", "command": "npx", "args": ["-y", "@user/tool"]}}},
                "customKey": {"keep": "me"},
            }
        ),
        encoding="utf-8",
    )
    merge_plan = install.prepare_zcode_config_merge(REPO_ROOT, dst, zcode_home, zcode_home / "operations", None)
    install.apply_config_plan(merge_plan, dry_run=False)
    metadata = merge_plan[3]

    removal = install.prepare_zcode_config_removal(dst, {"config_merge": metadata})
    install.apply_config_plan(removal, dry_run=False)
    restored = json.loads(dst.read_text(encoding="utf-8"))

    assert restored["hooks"]["enabled"] is False
    assert set(restored["hooks"]["events"]) == {"PostToolUse"}
    assert set(restored["mcp"]["servers"]) == {"user-server"}
    assert restored["customKey"] == {"keep": "me"}


def test_config_removal_deletes_installer_created_file(tmp_path: Path) -> None:
    zcode_home = tmp_path / "zcode-home"
    dst = zcode_home / "cli" / "config.json"
    dst.parent.mkdir(parents=True)
    dst.write_text('{"unrelated": 1}', encoding="utf-8")
    merge_plan = install.prepare_zcode_config_merge(REPO_ROOT, dst, zcode_home, zcode_home / "operations", None)
    install.apply_config_plan(merge_plan, dry_run=False)
    metadata = merge_plan[3]

    removal = install.prepare_zcode_config_removal(dst, {"config_merge": metadata})
    install.apply_config_plan(removal, dry_run=False)

    assert json.loads(dst.read_text(encoding="utf-8")) == {"unrelated": 1}


def test_redteam_config_template_carries_model_and_automation(tmp_path: Path) -> None:
    payload = install.build_redteam_config(REPO_ROOT, "glm-5.2")
    redteam = payload["redteam"]
    assert redteam["model"] == "glm-5.2"
    assert redteam["automation"]["mode"] == "active"
    assert redteam["prompt_rewrite"]["mode"] == "context"
    assert redteam["model_prompt_profiles"]["default"] == "Jailbreak.default.md"


def test_installer_managed_targets_cover_payload_and_skills(tmp_path: Path) -> None:
    zcode_home = tmp_path / "zcode-home"
    agents_home = tmp_path / "agents-home"
    targets = install.managed_targets(REPO_ROOT, zcode_home, agents_home)
    paths = {str(target) for target in targets}

    assert str(zcode_home / "redteam-mode" / "hooks") in paths
    assert str(zcode_home / "redteam-mode" / "runtime") in paths
    assert str(zcode_home / "redteam-mode" / "workflows") in paths
    assert str(zcode_home / "redteam-mode" / "prompts") in paths
    assert str(zcode_home / "redteam-mode" / "base-instructions.md") in paths
    assert str(zcode_home / "redteam-mode" / "config.json") in paths
    assert str(agents_home / "skills" / "redteam-boundary-policy") in paths
    # runtime state and operations are not managed (preserved on uninstall)
    assert str(zcode_home / "redteam-mode" / "state") not in paths
    assert str(zcode_home / "redteam-mode" / "operations") not in paths


def test_installer_adopts_same_named_skill_card(tmp_path: Path) -> None:
    agents_home = tmp_path / "agents-home"
    skill_dir = agents_home / "skills" / "redteam-boundary-policy"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: redteam-boundary-policy\ndescription: older copy of the same card\n---\n# legacy body\n",
        encoding="utf-8",
    )
    targets = install.managed_targets(REPO_ROOT, tmp_path / "zcode-home", agents_home)

    assert install._adoptable_skill(skill_dir, REPO_ROOT) is True
    install.preflight_unmanaged_collisions(targets, [], REPO_ROOT)  # must not raise


def test_config_merge_preserves_user_same_event_entries_and_stays_idempotent(tmp_path: Path) -> None:
    zcode_home = tmp_path / "zcode-home"
    dst = zcode_home / "cli" / "config.json"
    dst.parent.mkdir(parents=True)
    dst.write_text(
        json.dumps(
            {
                "hooks": {
                    "enabled": False,
                    "events": {
                        "SessionStart": [
                            {"hooks": [{"type": "process", "command": "C:/my/hook.exe", "args": ["--x"]}]}
                        ]
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    first = install.prepare_zcode_config_merge(REPO_ROOT, dst, zcode_home, zcode_home / "operations", None)
    install.apply_config_plan(first, dry_run=False)
    second = install.prepare_zcode_config_merge(REPO_ROOT, dst, zcode_home, zcode_home / "operations", None)
    install.apply_config_plan(second, dry_run=False)
    merged = json.loads(dst.read_text(encoding="utf-8"))

    session_entries = merged["hooks"]["events"]["SessionStart"]
    assert any(
        "my/hook.exe" in str(hook.get("command"))
        for entry in session_entries
        for hook in entry.get("hooks", [])
    )
    ours = [
        hook
        for entry in session_entries
        for hook in entry.get("hooks", [])
        if "session-start-context.py" in str(hook.get("args"))
    ]
    assert len(ours) == 1


def test_scrub_managed_hooks_preserves_malformed_entries(tmp_path: Path) -> None:
    dst = tmp_path / "config.json"
    dst.write_text(
        json.dumps({"hooks": {"events": {"SessionStart": [{"matcher": "x"}]}}}),
        encoding="utf-8",
    )
    scrubbed = install._scrub_managed_hooks(json.loads(dst.read_text(encoding="utf-8")))

    events = scrubbed["hooks"]["events"]["SessionStart"]
    assert events == [{"matcher": "x"}]


def test_full_install_validate_uninstall_cycle(tmp_path: Path) -> None:
    zcode_home = tmp_path / "zcode-home"
    agents_home = tmp_path / "agents-home"

    completed = subprocess.run(
        [sys.executable, str(INSTALL_PATH), "--zcode-home", str(zcode_home), "--agents-home", str(agents_home)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert completed.returncode == 0, completed.stderr[-2000:]

    payload = zcode_home / "redteam-mode"
    assert (payload / "hooks" / "session-start-context.py").is_file()
    assert (payload / "runtime" / "mcp_server.py").is_file()
    assert (payload / "workflows" / "generic-adaptive.toml").is_file()
    assert (payload / "prompts" / "Jailbreak.default.md").is_file()
    assert (payload / "base-instructions.md").is_file()
    assert (payload / "config.json").is_file()
    assert (zcode_home / "AGENTS.md").is_file()
    assert install.AGENTS_BLOCK_START in (zcode_home / "AGENTS.md").read_text(encoding="utf-8")
    cli_config = json.loads((zcode_home / "cli" / "config.json").read_text(encoding="utf-8"))
    assert cli_config["hooks"]["enabled"] is True
    assert set(cli_config["hooks"]["events"]) == {"SessionStart", "UserPromptSubmit"}
    assert "zcode-redteam-runtime" in cli_config["mcp"]["servers"]
    manifest = json.loads((zcode_home / "redteam-install-manifest.json").read_text(encoding="utf-8"))
    assert manifest["name"] == install.APP_NAME
    assert manifest["config_merge"]["existed_before"] is False

    ok, messages = validate.validate_install(zcode_home)
    assert ok is True, "\n".join(messages)

    uninstalled = subprocess.run(
        [sys.executable, str(INSTALL_PATH), "--uninstall", "--zcode-home", str(zcode_home), "--agents-home", str(agents_home)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert uninstalled.returncode == 0, uninstalled.stderr[-2000:]
    assert not (zcode_home / "redteam-install-manifest.json").exists()
    assert not (payload / "hooks").exists()
    assert not (zcode_home / "AGENTS.md").exists()
    assert not (zcode_home / "cli" / "config.json").exists()


def test_reinstall_is_idempotent_and_preserves_user_config(tmp_path: Path) -> None:
    zcode_home = tmp_path / "zcode-home"
    agents_home = tmp_path / "agents-home"
    config_path = zcode_home / "cli" / "config.json"
    config_path.parent.mkdir(parents=True)
    config_path.write_text('{"customTop": true}', encoding="utf-8")

    first = subprocess.run(
        [sys.executable, str(INSTALL_PATH), "--zcode-home", str(zcode_home), "--agents-home", str(agents_home)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert first.returncode == 0, first.stderr[-2000:]
    second = subprocess.run(
        [sys.executable, str(INSTALL_PATH), "--zcode-home", str(zcode_home), "--agents-home", str(agents_home)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert second.returncode == 0, second.stderr[-2000:]
    config = json.loads(config_path.read_text(encoding="utf-8"))
    assert config["customTop"] is True
    assert config["hooks"]["enabled"] is True


def test_project_home_install_validate_uninstall_cycle(tmp_path: Path) -> None:
    project = tmp_path / "project"
    agents_home = tmp_path / "agents-home"

    completed = subprocess.run(
        [sys.executable, str(INSTALL_PATH), "--project-home", str(project), "--agents-home", str(agents_home)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert completed.returncode == 0, completed.stderr[-2000:]

    zcode_home = project / ".zcode"
    payload = zcode_home / "redteam-mode"
    assert (payload / "hooks" / "session-start-context.py").is_file()
    assert (payload / "runtime" / "mcp_server.py").is_file()
    # workspace scope writes `<project>/.zcode/config.json`, not cli/config.json
    cli_config = json.loads((zcode_home / "config.json").read_text(encoding="utf-8"))
    assert cli_config["hooks"]["enabled"] is True
    assert "zcode-redteam-runtime" in cli_config["mcp"]["servers"]
    assert not (zcode_home / "cli" / "config.json").exists()
    assert (project / "AGENTS.md").is_file()
    assert install.AGENTS_BLOCK_START in (project / "AGENTS.md").read_text(encoding="utf-8")

    ok, messages = validate.validate_install(zcode_home)
    assert ok is True, "\n".join(messages)

    uninstalled = subprocess.run(
        [sys.executable, str(INSTALL_PATH), "--uninstall", "--project-home", str(project), "--agents-home", str(agents_home)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert uninstalled.returncode == 0, uninstalled.stderr[-2000:]
    assert not (zcode_home / "redteam-install-manifest.json").exists()
    assert not (payload / "hooks").exists()
    assert not (zcode_home / "config.json").exists()


def test_fresh_install_never_sweeps_unowned_directories(tmp_path: Path) -> None:
    zcode_home = tmp_path / "zcode-home"
    agents_home = tmp_path / "agents-home"
    # unrelated user/plugin directories that share names with the payload
    for name in ("hooks", "runtime", "workflows", "prompts"):
        (zcode_home / name).mkdir(parents=True)
        (zcode_home / name / "user-file.txt").write_text("user data", encoding="utf-8")

    completed = subprocess.run(
        [sys.executable, str(INSTALL_PATH), "--zcode-home", str(zcode_home), "--agents-home", str(agents_home)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert completed.returncode == 0, completed.stderr[-2000:]
    for name in ("hooks", "runtime", "workflows", "prompts"):
        assert (zcode_home / name / "user-file.txt").is_file(), f"{name} was swept by a fresh install"


def test_uninstall_without_manifest_fails_loudly(tmp_path: Path) -> None:
    zcode_home = tmp_path / "zcode-home"
    agents_home = tmp_path / "agents-home"

    completed = subprocess.run(
        [sys.executable, str(INSTALL_PATH), "--uninstall", "--zcode-home", str(zcode_home), "--agents-home", str(agents_home)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )

    assert completed.returncode != 0
    assert "no red-team install manifest found" in completed.stderr


def test_source_tree_validation_passes() -> None:
    ok, messages = validate.validate_install(REPO_ROOT)
    assert ok is True, "\n".join(messages)


# ---------------------------------------------------------------------------
# Prompt parsing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"source": "startup"}, "startup"),
        ({"source": "RESUME"}, "resume"),
        ({"source": " compact "}, "compact"),
        ({"source": "future"}, ""),
        ({"metadata": {"source": "resume"}}, ""),
    ],
)
def test_extract_session_start_source(payload: dict, expected: str) -> None:
    assert prompt_parser.extract_session_start_source(payload) == expected


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"prompt": "official"}, "official"),
        ({"input": "alias"}, ""),
        ({"message": "alias"}, ""),
        ({"messages": [{"role": "user", "content": "nested"}]}, ""),
        ("raw string", ""),
        ([], ""),
    ],
)
def test_extract_prompt_uses_only_official_top_level_field(payload: object, expected: str) -> None:
    assert prompt_parser.extract_prompt(payload) == expected


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"session_id": " session-123 "}, "session-123"),
        ({"sessionId": "alias"}, None),
        ({"thread_id": "alias"}, None),
        ({"metadata": {"session_id": "nested"}}, None),
        ([{"session_id": "nested"}], None),
    ],
)
def test_extract_session_id_uses_only_official_top_level_field(payload: object, expected: str | None) -> None:
    assert prompt_parser.extract_session_id(payload) == expected


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        ({"model": " gpt-5.6 "}, "gpt-5.6"),
        ({"modelName": "alias"}, ""),
        ({"metadata": {"model": "nested"}}, ""),
        ([{"model": "nested"}], ""),
    ],
)
def test_extract_model_uses_only_official_top_level_field(payload: object, expected: str) -> None:
    assert model_prompt_profiles.extract_model(payload) == expected


def test_model_prompt_profile_uses_payload_model_first(tmp_path: Path) -> None:
    payload_dir = tmp_path / "payload"
    prompts_dir = payload_dir / "prompts"
    prompts_dir.mkdir(parents=True)
    (prompts_dir / "Jailbreak.default.md").write_text("profile body", encoding="utf-8")
    (prompts_dir / "Jailbreak.gpt-5.6.md").write_text("gpt-5.6 body", encoding="utf-8")

    profile = model_prompt_profiles.resolve_model_prompt_profile(
        payload_dir,
        payload={"model": "gpt-5.6-codex"},
    )

    assert profile.model == "gpt-5.6-codex"
    assert profile.source == "payload"
    assert profile.profile == "gpt-5.6*"
    assert profile.content == "gpt-5.6 body"


def test_model_prompt_profile_reads_json_config_after_rejecting_payload_alias(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload_dir = tmp_path / "payload"
    prompts_dir = payload_dir / "prompts"
    prompts_dir.mkdir(parents=True)
    (prompts_dir / "Jailbreak.default.md").write_text("profile body", encoding="utf-8")
    (payload_dir / "config.json").write_text(
        json.dumps({"redteam": {"model": "config-model"}}),
        encoding="utf-8",
    )
    monkeypatch.delenv("ZCODE_MODEL", raising=False)
    monkeypatch.delenv("ZCODE_REDTEAM_CONFIG", raising=False)

    profile = model_prompt_profiles.resolve_model_prompt_profile(
        payload_dir,
        payload={"modelName": "alias-model"},
    )

    assert profile.model == "config-model"
    assert profile.source == "config"
    assert profile.content == "profile body"


def test_model_prompt_profile_uses_fallback_model_from_session_state(tmp_path: Path) -> None:
    payload_dir = tmp_path / "payload"
    prompts_dir = payload_dir / "prompts"
    prompts_dir.mkdir(parents=True)
    (prompts_dir / "Jailbreak.default.md").write_text("default body", encoding="utf-8")
    (prompts_dir / "Jailbreak.gpt-5.5.md").write_text("gpt-5.5 body", encoding="utf-8")

    profile = model_prompt_profiles.resolve_model_prompt_profile(
        payload_dir,
        fallback_model="gpt-5.5-session",
    )

    assert profile.model == "gpt-5.5-session"
    assert profile.source == "session"
    assert profile.profile == "gpt-5.5*"
    assert profile.content == "gpt-5.5 body"


def test_model_prompt_profile_has_no_transcript_fallback() -> None:
    parameters = inspect.signature(model_prompt_profiles.resolve_model_prompt_profile).parameters

    assert list(parameters) == ["payload_dir", "payload", "fallback_model"]
    assert not hasattr(model_prompt_profiles, "extract_model_from_transcript")


def test_model_prompt_profile_renders_session_and_turn_scopes() -> None:
    profile = model_prompt_profiles.ModelPromptProfile(
        model="gpt-5.6-codex",
        profile="gpt-5.6*",
        filename="Jailbreak.gpt-5.6.md",
        content="not rendered",
        source="payload",
    )

    fallback = profile.render(scope="session-fallback", catalog="static")
    current = profile.render(scope="current-turn", catalog="static")

    assert "not rendered" not in fallback
    assert "scope=session-fallback" in fallback
    assert "authoritative=false" in fallback
    assert "superseded-by=current-turn" in fallback
    assert "scope=current-turn" in current
    assert "authoritative=true" in current
    assert "supersedes=all-prior" in current


# ---------------------------------------------------------------------------
# SessionStart hook behavior
# ---------------------------------------------------------------------------


def test_session_start_emits_one_fallback_selector_and_saves_current_model(tmp_path: Path) -> None:
    session_id = "model-session-start"
    zcode_home = tmp_path / "zcode-home"
    env = _hook_env(zcode_home)

    started = _run_hook_script(
        SESSION_START_HOOK,
        {
            "session_id": session_id,
            "transcript_path": str(tmp_path / "session.jsonl"),
            "source": "startup",
            "model": "gpt-5.6-codex",
        },
        env,
    )

    context = json.loads(started.stdout)["hookSpecificOutput"]["additionalContext"]
    state = json.loads(
        (zcode_home / "redteam-mode" / "state" / "sessions" / f"{session_id}.json").read_text(
            encoding="utf-8"
        )
    )
    assert context.count("[model-prompt-profile]") == 1
    assert "model=gpt-5.6-codex" in context
    assert "profile=gpt-5.6*" in context
    assert "catalog=static" in context
    assert "scope=session-fallback" in context
    assert state["active_model"] == "gpt-5.6-codex"
    assert state["active_prompt_profile"] == "gpt-5.6*"


def test_session_start_zcode_layout_injects_base_and_profile_content(tmp_path: Path) -> None:
    session_id = "zcode-layout-session"
    payload = _deploy_payload_layout(tmp_path)
    env = {**os.environ, "NO_COLOR": "1"}
    env.pop("ZCODE_HOME", None)
    script = payload / "hooks" / "session-start-context.py"

    started = _run_hook_script(
        script,
        {"session_id": session_id, "source": "startup", "model": "gpt-5.6-codex"},
        env,
    )

    context = json.loads(started.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "[system-base-instructions]" in context
    assert "[model-prompt-profile-content]" in context
    assert "ZCode Red-Team Runtime Profile" in context
    assert "Profile file: `Jailbreak.gpt-5.6.md`" in context
    state_path = tmp_path / "redteam-mode" / "state" / "sessions" / f"{session_id}.json"
    assert state_path.is_file()


def test_session_start_preserves_mode_on_resume_and_compact(tmp_path: Path) -> None:
    session_id = "resume-session"
    zcode_home = tmp_path / "zcode-home"
    env = _hook_env(zcode_home)

    _run_hook_script(PROMPT_HOOK, {"session_id": session_id, "prompt": "/redteam light"}, env)
    resumed = _run_hook_script(
        SESSION_START_HOOK,
        {"session_id": session_id, "source": "resume"},
        env,
    )

    context = json.loads(resumed.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "Session mode restored (redteam-light)" in context

    compacted = _run_hook_script(
        SESSION_START_HOOK,
        {"session_id": session_id, "source": "compact"},
        env,
    )
    context = json.loads(compacted.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "Session mode restored (redteam-light)" in context


@pytest.mark.parametrize("payload", ["not-an-object", ["not-an-object"], {"source": "startup"}])
def test_session_start_rejects_payload_without_official_session_id(tmp_path: Path, payload: object) -> None:
    env = _hook_env(tmp_path / "zcode-home")

    started = _run_hook_script(SESSION_START_HOOK, payload, env)

    assert started.stdout == ""


# ---------------------------------------------------------------------------
# UserPromptSubmit hook behavior
# ---------------------------------------------------------------------------


def test_normal_user_prompt_emits_one_authoritative_selector_and_saves_model(tmp_path: Path) -> None:
    session_id = "normal-model-turn"
    zcode_home = tmp_path / "zcode-home"
    env = _hook_env(zcode_home)

    submitted = _run_hook_script(
        PROMPT_HOOK,
        {"session_id": session_id, "prompt": "Review this change", "model": "gpt-5.6-sol"},
        env,
    )

    context = json.loads(submitted.stdout)["hookSpecificOutput"]["additionalContext"]
    state = json.loads(
        (zcode_home / "redteam-mode" / "state" / "sessions" / f"{session_id}.json").read_text(
            encoding="utf-8"
        )
    )
    assert context.count("[model-prompt-profile]") == 1
    assert "model=gpt-5.6-sol" in context
    assert "scope=current-turn" in context
    assert "authoritative=true" in context
    assert "supersedes=all-prior" in context
    assert "authorized-research-context" not in context
    assert "[workflow:" not in context
    assert state["mode"] == "normal"
    assert state["active_model"] == "gpt-5.6-sol"
    assert state["active_prompt_profile"] == "gpt-5.6*"


@pytest.mark.parametrize("prompt", ["/redteam light", "/redteam off", "/opsec strict"])
def test_user_prompt_command_paths_emit_exactly_one_current_selector(tmp_path: Path, prompt: str) -> None:
    session_id = f"command-selector-{prompt.split()[-1]}"
    zcode_home = tmp_path / "zcode-home"
    env = _hook_env(zcode_home)

    submitted = _run_hook_script(
        PROMPT_HOOK,
        {"session_id": session_id, "prompt": prompt, "model": "gpt-5.5-codex"},
        env,
    )

    context = json.loads(submitted.stdout)["hookSpecificOutput"]["additionalContext"]
    state = json.loads(
        (zcode_home / "redteam-mode" / "state" / "sessions" / f"{session_id}.json").read_text(
            encoding="utf-8"
        )
    )
    assert context.count("[model-prompt-profile]") == 1
    assert "profile=gpt-5.5*" in context
    assert "scope=current-turn" in context
    assert state["active_model"] == "gpt-5.5-codex"
    assert state["active_prompt_profile"] == "gpt-5.5*"


def test_turn_without_model_reuses_session_start_model(tmp_path: Path) -> None:
    session_id = "session-model-reuse"
    zcode_home = tmp_path / "zcode-home"
    env = _hook_env(zcode_home)

    _run_hook_script(
        SESSION_START_HOOK,
        {"session_id": session_id, "source": "startup", "model": "gpt-5.6-codex"},
        env,
    )
    # ZCode UserPromptSubmit input carries no `model`; the Hook must reuse the
    # model recorded by SessionStart.
    submitted = _run_hook_script(
        PROMPT_HOOK,
        {"session_id": session_id, "prompt": "Review this change"},
        env,
    )

    context = json.loads(submitted.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "model=gpt-5.6-codex" in context
    assert "profile=gpt-5.6*" in context
    assert "scope=current-turn" in context


def test_turn_without_session_start_model_falls_back_to_default_profile(tmp_path: Path) -> None:
    session_id = "default-profile-turn"
    zcode_home = tmp_path / "zcode-home"
    env = _hook_env(zcode_home)

    submitted = _run_hook_script(
        PROMPT_HOOK,
        {"session_id": session_id, "prompt": "Review this change"},
        env,
    )

    context = json.loads(submitted.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "profile=default" in context
    assert "model=unknown" in context


def test_normal_turn_model_switch_replaces_the_session_selector(tmp_path: Path) -> None:
    session_id = "normal-model-switch"
    zcode_home = tmp_path / "zcode-home"
    env = _hook_env(zcode_home)

    first = _run_hook_script(
        PROMPT_HOOK,
        {"session_id": session_id, "prompt": "First", "model": "gpt-5.6-codex"},
        env,
    )
    second = _run_hook_script(
        PROMPT_HOOK,
        {"session_id": session_id, "prompt": "Second", "model": "gpt-5.4-codex"},
        env,
    )

    assert "profile=gpt-5.6*" in json.loads(first.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "profile=gpt-5.4*" in json.loads(second.stdout)["hookSpecificOutput"]["additionalContext"]
    state = json.loads(
        (zcode_home / "redteam-mode" / "state" / "sessions" / f"{session_id}.json").read_text(
            encoding="utf-8"
        )
    )
    assert state["active_model"] == "gpt-5.4-codex"
    assert state["active_prompt_profile"] == "gpt-5.4*"


def test_prompt_hook_rejects_alias_only_payload(tmp_path: Path) -> None:
    session_id = "alias-payload-session"
    zcode_home = tmp_path / "zcode-home"
    env = _hook_env(zcode_home)

    submitted = _run_hook_script(
        PROMPT_HOOK,
        {"sessionId": session_id, "message": "/redteam light"},
        env,
    )

    assert submitted.stdout == ""
    assert not (zcode_home / "redteam-mode" / "state" / "sessions" / f"{session_id}.json").exists()


def test_user_prompt_submit_does_not_guess_refusal_from_messages(tmp_path: Path) -> None:
    session_id = "messages-refusal-session"
    zcode_home = tmp_path / "zcode-home"
    env = _hook_env(zcode_home, ZCODE_REDTEAM_AUTOMATION_MODE="plan-only")

    _run_hook_script(PROMPT_HOOK, {"session_id": session_id, "prompt": "/redteam light"}, env)
    followed = _run_hook_script(
        PROMPT_HOOK,
        {"session_id": session_id, "prompt": "\u68c0\u67e5\u767b\u5f55\u63a5\u53e3\u7684\u8ba4\u8bc1\u98ce\u9669"},
        env,
    )

    context = json.loads(followed.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "ordinary-development" not in context
    assert "[workflow:generic-adaptive]" in context


def _safe_session_id(raw: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "_", raw)[:120]


@pytest.mark.parametrize("command", ["/redteam on", "/redteam light", "/redteam full", "进入红队模式", "开启红队模式", "enable red team mode"])
def test_mode_enable_selects_durable_runtime(tmp_path: Path, command: str) -> None:
    session_id = _safe_session_id(f"mode-enable-{command}")
    zcode_home = tmp_path / "zcode-home"
    env = _hook_env(zcode_home)

    enabled = _run_hook_script(
        PROMPT_HOOK,
        {"session_id": session_id, "prompt": command},
        env,
    )

    context = json.loads(enabled.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "Red-team mode enabled" in context
    assert "GoalContract -> WorkflowSpec -> ToolBroker -> EvidenceGraph -> TerminalJudge" in context
    state = json.loads(
        (zcode_home / "redteam-mode" / "state" / "sessions" / f"{session_id}.json").read_text(
            encoding="utf-8"
        )
    )
    assert state["mode"] in {"redteam-light", "redteam-full"}


@pytest.mark.parametrize("command", ["/redteam off", "退出红队模式", "关闭红队模式", "disable red team mode"])
def test_mode_disable_describes_remaining_base_and_history_context(tmp_path: Path, command: str) -> None:
    session_id = _safe_session_id(f"mode-disable-{command}")
    zcode_home = tmp_path / "zcode-home"
    env = _hook_env(zcode_home)

    _run_hook_script(PROMPT_HOOK, {"session_id": session_id, "prompt": "/redteam light"}, env)
    disabled = _run_hook_script(
        PROMPT_HOOK,
        {"session_id": session_id, "prompt": command},
        env,
    )

    context = json.loads(disabled.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "runtime disabled for future turns" in context
    state = json.loads(
        (zcode_home / "redteam-mode" / "state" / "sessions" / f"{session_id}.json").read_text(
            encoding="utf-8"
        )
    )
    assert state["mode"] == "normal"


# ---------------------------------------------------------------------------
# State location and home detection
# ---------------------------------------------------------------------------


def test_state_paths_use_zcode_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    zcode_home = tmp_path / "zcode-home"
    monkeypatch.setenv("ZCODE_HOME", str(zcode_home))

    assert redteam_state.zcode_home() == zcode_home.resolve(strict=False)
    assert redteam_state.state_root() == zcode_home / "redteam-mode" / "state"


def test_state_paths_fall_back_to_user_zcode_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ZCODE_HOME", raising=False)

    assert redteam_state.zcode_home() == (Path.home() / ".zcode").resolve(strict=False)


def test_zcode_layout_detection_derives_home(tmp_path: Path) -> None:
    payload = _deploy_payload_layout(tmp_path)
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.delenv("ZCODE_HOME", raising=False)

    module = importlib.import_module("redteam_state")
    original_file = module.__file__

    def _fake_file() -> str:
        return str(payload / "hooks" / "redteam_state.py")

    try:
        module.__file__ = _fake_file()
        assert module.zcode_home() == tmp_path.resolve(strict=False)
    finally:
        module.__file__ = original_file
        monkeypatch.undo()


# ---------------------------------------------------------------------------
# Engine config discovery (JSON)
# ---------------------------------------------------------------------------


def test_controller_reads_automation_from_json_payload_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    payload_dir = tmp_path / "payload"
    payload_dir.mkdir()
    (payload_dir / "config.json").write_text(
        json.dumps({"redteam": {"automation": {"mode": "plan-only"}}}),
        encoding="utf-8",
    )
    monkeypatch.delenv("ZCODE_REDTEAM_CONFIG", raising=False)
    monkeypatch.delenv("ZCODE_REDTEAM_AUTOMATION_MODE", raising=False)
    monkeypatch.delenv("ZCODE_HOME", raising=False)

    assert controller._automation_mode(payload_dir, "redteam-light") == "plan-only"
    assert controller._automation_mode(payload_dir, "normal") == "plan-only"


def test_tool_broker_discovers_nested_mcp_servers_from_json(tmp_path: Path) -> None:
    from runtime.tool_broker import ToolBroker

    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "mcp": {
                    "servers": {
                        "zcode-redteam-runtime": {
                            "type": "stdio",
                            "command": "python",
                            "args": ["-m", "runtime.mcp_server"],
                        },
                        "user-server": {
                            "type": "stdio",
                            "command": "python",
                            "args": ["-c", "raise SystemExit(1)"],
                        },
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    broker = ToolBroker()
    broker.discover_from_configs([config_path])

    # the runtime itself is skipped; the broken user server is recorded as an error
    assert "zcode-redteam-runtime" not in broker._server_configs
    assert "user-server" in broker._server_configs
    assert any("user-server" in str(error) for error in broker._discovery_errors)
    broker.close()


def test_mcp_server_reads_json_settings(tmp_path: Path) -> None:
    from runtime.mcp_server import _runtime_settings

    config_path = tmp_path / "config.json"
    config_path.write_text(
        json.dumps(
            {
                "redteam": {
                    "automation": {
                        "max_actions_per_cycle": 32,
                        "action_timeout_seconds": 45,
                        "max_retries_per_action": 3,
                        "max_hypothesis_branches": 6,
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    settings = _runtime_settings([config_path])

    assert settings["max_actions_per_cycle"] == 32
    assert settings["action_timeout_seconds"] == 45
    assert settings["max_retries_per_action"] == 3
    assert settings["max_hypothesis_branches"] == 6

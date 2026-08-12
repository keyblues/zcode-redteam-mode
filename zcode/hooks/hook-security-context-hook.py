#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path

HOOKS_DIR = Path(__file__).resolve().parent
PAYLOAD_DIR = HOOKS_DIR.parent
for candidate in (HOOKS_DIR, PAYLOAD_DIR):
    candidate_str = str(candidate)
    if candidate_str not in sys.path:
        sys.path.insert(0, candidate_str)

from core import build_authorization_context, emit_hook_json, extract_prompt, extract_session_id, load_runtime_state, parse_mode_command, parse_opsec_command, resolve_model_prompt_profile, save_runtime_state
from core.controller import process_turn
from core.prompt_parser import decode_stdin
from redteam_state import default_state, session_state_lock


def _process_session(payload: dict, prompt: str, session_id: str) -> None:
    state = load_runtime_state(session_id=session_id)
    # ZCode does not include `model` on UserPromptSubmit input; reuse the model
    # recorded by SessionStart so the current-turn selector stays authoritative.
    profile = resolve_model_prompt_profile(PAYLOAD_DIR, payload=payload, fallback_model=state.active_model)
    selector = profile.render(scope="current-turn", catalog="static")
    state.active_model = profile.model
    state.active_prompt_profile = profile.profile

    mode = parse_mode_command(prompt)
    if mode is not None:
        if mode == "normal":
            state = replace(
                default_state(session_id),
                active_model=profile.model,
                active_prompt_profile=profile.profile,
            )
            save_runtime_state(state, session_id=session_id)
            print(
                emit_hook_json(
                    "UserPromptSubmit",
                    "[mode] Durable red-team operation runtime disabled for future turns. "
                    "The base instruction.ctf.md profile and previous task context remain active. "
                    "The session state file remains stored with mode reset to normal. "
                    "Use /clear or start a new task to remove prior per-session context.\n"
                    f"{selector}",
                )
            )
        else:
            state = replace(
                default_state(session_id),
                mode=mode,
                opsec_level=state.opsec_level,
                active_model=profile.model,
                active_prompt_profile=profile.profile,
            )
            save_runtime_state(state, session_id=session_id)
            context = (
                f"[mode] Red-team mode enabled ({mode}). Future prompts will use "
                "GoalContract -> WorkflowSpec -> ToolBroker -> EvidenceGraph -> TerminalJudge execution "
                "until explicitly disabled. The chain does not require copied user tool output."
            )
            context = f"{build_authorization_context(mode)}\n{context}\n{selector}"
            print(
                emit_hook_json(
                    "UserPromptSubmit",
                    context,
                )
            )
        return

    opsec = parse_opsec_command(prompt)
    if opsec is not None:
        state = replace(state, opsec_level=opsec)
        save_runtime_state(state, session_id=session_id)
        print(emit_hook_json("UserPromptSubmit", f"[mode] OPSEC level updated to {opsec}.\n{selector}"))
        return

    if state.mode == "normal":
        save_runtime_state(state, session_id=session_id)
        print(emit_hook_json("UserPromptSubmit", selector))
        return

    result = process_turn(
        prompt=prompt,
        state=state,
        payload_dir=PAYLOAD_DIR,
        assistant_summary="",
    )
    next_state = result.state
    next_state.active_model = profile.model
    next_state.active_prompt_profile = profile.profile
    research_context = "" if result.reason_code == "ordinary-development" else build_authorization_context(state.mode)
    context = "\n".join(part for part in (research_context, result.brief, selector) if part)
    if result.overlay:
        context = f"{context}\n{result.overlay}"
    save_runtime_state(next_state, session_id=session_id)
    print(emit_hook_json("UserPromptSubmit", context))


def main() -> None:
    raw = decode_stdin(sys.stdin.buffer.read())
    if not raw.strip():
        return
    try:
        payload = json.loads(raw)
    except Exception:
        return
    if not isinstance(payload, dict):
        return

    prompt = extract_prompt(payload)
    if not prompt.strip():
        return

    session_id = extract_session_id(payload)
    if not session_id:
        return
    with session_state_lock(session_id):
        _process_session(payload, prompt, session_id)


if __name__ == "__main__":
    main()

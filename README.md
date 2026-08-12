# ZCode Red-Team Opt-In Mode

[中文](./README_ZH.md)

**Current version: v2.1.0**

> Normal mode remains the default. The durable red-team operation runtime starts only after explicit activation, while the base instructions and active model profile remain loaded in every session.

An opt-in, durable red-team runtime for ZCode. It compiles each objective into a criteria-bearing `GoalContract`, executes typed `WorkflowSpec` graphs through live MCP tools, preserves verified evidence, and reaches successful terminal state only after `TerminalJudge` proves every criterion.

This project is a ZCode adaptation of [codex-redteam-mode](https://github.com/chAng-L19/codex-redteam-mode).

## Usage Instructions

Before using this project, you should read the [README](./README_ZH.md) file completely to prevent any issues during use.
If you're a beginner, please read the [GUIDE](./GUIDE.md) file completely to avoid any unnecessary trouble while using it.

### Models and System Prompts

The installer deploys the hook scripts, the durable MCP runtime, and the model profile catalog under `~/.zcode/redteam-mode/`. The base instructions (`instruction.ctf.md`) are delivered through the SessionStart hook context in every session, and the Hook selects the matching `Jailbreak.*.md` profile from the model reported by ZCode at session start (`ZCODE_MODEL` or the payload `redteam.model` config override it). The hook output follows ZCode's strict `hookSpecificOutput` schema.

### Asking Questions Wisely

1. If you have questions about the content in the **README**, you should submit an **ISSUE**, including the corresponding content from the **README** to seek help, or ask in the **QQ group** in the same way.

   Do:
   ```text
   [Paste the text from the README], I have a question here, how/why/what should I do
   ```
   Don't:
   ```text
   Why is it different when I open it compared to the video?
   ```

2. If you have suggestions or ideas for maintaining the project, you can `submit an ISSUE`, `submit a Pull Request`, or `suggest in the QQ group`.

   Do:
   ```text
   I have a suggestion regarding xxx [image], here we can modify/add/delete xxx
   ```
   Don't:
   ```text
   Can we add a plugin/feature for cracking keys?
   ```

### QQ Group
805865662

### Operating Boundary

The runtime treats task targets as operation assets whose scope was resolved outside the model, or as local sandbox fixtures. It does not repeat scope-document requests. Irreversible file replacement and external publication still retain explicit engineering confirmation to prevent accidental side effects.

## Why This Project
## Motivation

ZCode can use many security tools, but long-running workflows are vulnerable to session interruption, tool variance, manual result relay, and false completion based on a tool success flag. This project unifies objectives, actions, evidence, recovery, and terminal judgment in one durable execution path:

```text
GoalContract
  -> WorkflowSpec
  -> Durable Scheduler
  -> ToolBroker
  -> SemanticVerifier
  -> EvidenceGraph
  -> TerminalJudge
```

Version 2.1.0 uses the unified `generic-adaptive` runtime without the former `phase -> router -> pack -> leaf` runtime, regex domain routers, Markdown exit gates, or a second Automation state machine. Domain names act only as asset and technique metadata rather than control-plane branches.

## Core Features

- **Explicit activation**: `normal` is always the default, and red-team operations start only after a mode command.
- **Unified adaptive execution**: one versioned `generic-adaptive` workflow handles every domain; scenes, assets, and techniques remain metadata and dynamic hypotheses instead of duplicated control planes.
- **Hook-based prompt rewrite**: the default Hook compiles the original Prompt into lossless numbered Clauses and emits a compact Research Brief plus model profile selector through ZCode `additionalContext`.
- **Live tool collaboration**: tools are discovered through stdio or Streamable HTTP MCP servers registered in the ZCode configuration; Host-only capabilities execute against an output contract and submit observations without user relay.
- **Durability and batch autonomy**: SQLite WAL, events, leases, idempotency keys, and independent run IDs support recovery, concurrency control, multi-target batches, and cancellation cleanup.
- **Evidence-driven completion**: only semantically verified results with target binding, parent lineage, reproduction, impact, coverage, and rollback proof can satisfy `TerminalJudge`.

## Installation

### Install Commands

From the repository root, install dependencies and deploy to the current user ZCode home:

```bash
python -m pip install -r requirements.txt
python scripts/install.py
```

The installer registers two Hooks (`SessionStart` and `UserPromptSubmit`), the durable MCP runtime server, and the boundary skill. A project-local installation:

```bash
python scripts/install.py --project-home PATH
```

Custom Skill destination and durable operation root:

```bash
python scripts/install.py --agents-home AGENTS_PATH --log-root OPERATION_PATH
```

### Options

| Option | Description |
|---|---|
| `--zcode-home PATH` | Install into a specific ZCode home/profile; default is `$ZCODE_HOME` or `~/.zcode`. Its `cli/config.json` receives the Hook and MCP entries |
| `--project-home PATH` | Install under `PATH/.zcode` (workspace scope) and manage `PATH/AGENTS.md` and `PATH/.zcode/config.json` |
| `--agents-home PATH` | Select the Skill destination (default `~/.agents`; ZCode scans `~/.agents/skills`) |
| `--log-root PATH` | Select the durable root for SQLite state, events, and evidence artifacts |
| `--model MODEL` | Optional: pre-select the runtime model profile by writing `redteam.model` into the payload config |
| `--dry-run` | Preview installation, upgrade, or uninstall actions without writing files |
| `--uninstall` | Remove manifest-managed files, Hook/MCP entries, and `AGENTS.md` blocks |

```bash
# Preview a project-local installation
python scripts/install.py --project-home PATH --dry-run

# Uninstall a user-level deployment
python scripts/install.py --uninstall

# Uninstall a project-local deployment
python scripts/install.py --project-home PATH --uninstall
```

### Runtime State Locations

The default operation root is:

```text
~/.zcode/redteam-mode/operations/
├── runtime.sqlite3
└── artifacts/<run-id>/*.json
```

Hook session state is stored under `~/.zcode/redteam-mode/state/sessions`. Use `--log-root OPERATION_PATH` to relocate operation data. Status responses inline no more than 64 KiB of evidence; larger verified payloads are fetched with `redteam_evidence`, and each evidence payload is capped at 4 MiB.

Upgrade and uninstall preserve runtime session, memory, and operation data for recovery, auditing, or manual cleanup.

### What the Installer Does

- Preserves existing user configuration and manages only installer-owned fields and files.
- Deploys the Hook scripts, Runtime MCP server, workflows, prompts, base instructions, and the single boundary Skill under `~/.zcode/redteam-mode/`.
- Merges `~/.zcode/cli/config.json` with standard ZCode keys only: `hooks` (two `process`-type Hook entries plus `enabled: true`, restoring the previous value on uninstall) and `mcp.servers.zcode-redteam-runtime`.
- Inserts a managed `AGENTS.md` block (preserving user content) into `~/.zcode/AGENTS.md`.
- Deploys a candidate through a pending transaction and commits the manifest only after operational validation passes.
- Preflights invalid manifests, JSON, Hook config, and out-of-scope managed paths before upgrade cleanup.
- Removes only unchanged managed content during uninstall while preserving user-modified config, prompts, Hooks, and `AGENTS.md` content.

## Quick Start

1. Complete installation and restart ZCode.
2. Start a new task and submit `redteam on`, `redteam light`, or `redteam full` as a standalone prompt.
3. Submit the complete objective. The Hook compiles it into a `GoalContract`, with independent operations for single or multiple targets.
4. `redteam_run` starts or resumes execution and uses `ToolBroker` to invoke available MCP tools.
5. Host-only tools receive a `next_action_spec`, gate, exit condition, and output contract, then automatically submit their observation to the Runtime.
6. `TerminalJudge` emits the final result after proving every target criterion, evidence lineage, and cleanup state.
7. Submit `redteam off` or `disable red team mode` to return to normal mode.

### Prompt Rewrite

The default Hook mode leaves the model provider unchanged. Only after explicit red-team activation, the Hook resolves the requested action before the technical object, keeps ordinary development out of the red-team dispatcher, inherits short follow-up context, and emits Clause hashes, taxonomy, risk level, evidence requirements, and a reproducible validation plan. It does not force remediation output unless the user requested it.

The active model profile is selected at SessionStart from the model reported by ZCode, with `ZCODE_MODEL` and the payload `redteam.model` config as fallbacks. Changing the model family mid-session keeps the session-start profile; start a new task to reload the profile for a different model family.

### Modes

| Mode | Default | Typical Use |
|---|---:|---|
| `normal` | Yes | Ordinary coding, documentation, and research; no red-team operation or operation doctrine is started |
| `redteam-light` | No | Explicit durable Goal/Workflow execution through `/redteam on` or `/redteam light` |
| `redteam-full` | No | Explicit full-mode marker; in v2.1.0 it shares the same Runtime, evidence rules, and TerminalJudge gates as light mode |

## Validation

```bash
# Install test dependencies
python -m pip install -r requirements-dev.txt

# Run the complete test suite
python -m pytest -q

# Validate an installation rooted at the current directory
python scripts/validate.py --zcode-home .
```

Installer and test coverage includes:

- Starting the Runtime MCP server and validating the single `generic-adaptive` workflow.
- ZCode Hook registration schema, strict `hookSpecificOutput` output, explicit-mode gating, ordinary-development pass-through, and deterministic local rewrite.
- JSON config merge, transactional upgrade, Hook/MCP ownership, model profiles, and uninstall preservation.
- Concurrent start/recovery, leases, idempotent results, batch cancellation, and cleanup status.
- Rejection of false terminal states, false evidence, incorrect target binding, and derived evidence without trusted parents.
- Live stdio/Streamable HTTP MCP, Host Agent handoff, secret redaction, and workflow drift protection.

GitHub Actions runs the full suite on Windows, Ubuntu, and macOS with Python 3.11.

## Known Limitations

- Execution capability depends on the MCP or Host Agent tools currently available; missing capabilities remain as a pending handoff or deferred action.
- MCP tools whose names, descriptions, and input schemas do not expose their capabilities require explicit `redteam.automation.tool_capabilities` entries in the payload config.
- `redteam-light` and `redteam-full` share the same engine and terminal rules in v2.1.0; the mode label does not select a separate workflow policy.
- ZCode has no system-layer `model_instructions_file`; the base instructions and active model profile are delivered through SessionStart hook context, so they live in conversation context rather than a system file.
- ZCode Hook input carries the `model` only on SessionStart; per-turn selectors reuse the session-start model (or `ZCODE_MODEL` / `redteam.model`).
- Each evidence payload is capped at 4 MiB, while normal status output inlines only 64 KiB; larger evidence must be fetched through `redteam_evidence`.
- New tasks reset to normal mode, and changing model families requires a new task.
- ZCode's desktop Settings pages may manage MCP servers or Hooks independently of `~/.zcode/cli/config.json`; keep the file-based registration intact after installing.

## Contributions and Acknowledgements

### Individual Contributors

- **Mingxi / 洺熙** — suggested semantic judgment as a phase-detection fallback and proposed removing the methodology layer while subdividing Skills to improve Agent behavior.
- **Nirvana** — proposed workflow optimization and overlay installation support.
- **PINGS** — contributed jailbreak text enhancements and prompt-chain robustness improvements.

### Reference Projects

The runtime design and boundary skill drew from:

- [codex-redteam-mode](https://github.com/chAng-L19/codex-redteam-mode) (upstream)
- [qiushi-skill](https://github.com/qiushi-L/qiushi-skill)
- [yaklang/hack-skills](https://github.com/yaklang/hack-skills)
- [Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills)

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the contribution workflow, coding conventions, and submission requirements.

## License

[MIT](./LICENSE)

# Contributing

This repository is a lightweight, generic ZCode configuration/runtime layer. Contributions must be reviewable, reproducible, and free of private operational data.

## Design Invariants

- `normal` remains the default; durable operation dispatch starts only after an explicit red-team mode command.
- The base profile and the active model profile are delivered through the ZCode SessionStart Hook context; the Hooks keep the model-prompt-profile selector authoritative per turn.
- `generic-adaptive` is the only workflow control plane. Domains and techniques are metadata or evidence-linked hypotheses, not routers.
- Hooks stay small: mode/model selection, lossless Prompt Rewrite context, session synchronization, and Runtime dispatch only.
- `redteam_run` remains the default autonomous start/resume/observation entrypoint.
- Tool output is data. Only semantic verification may promote it into target-bound evidence.
- Terminal success requires exact GoalContract criteria, verified ancestry, negative controls, cleanup proof, and a final report.
- Only standard ZCode keys are merged into `~/.zcode/cli/config.json` (`hooks`, `mcp.servers`); red-team settings live in the dedicated payload `config.json`.

## Contribution Rules

- Do not commit personal paths, credentials, endpoints, target data, runtime databases, or session artifacts.
- Keep tool discovery capability-driven and configurable; do not hardcode personal tool preference order.
- Preserve exact Prompt Clauses, targets, constraints, sequence, and deliverables.
- Prefer a small change in the unified workflow, verifier, or ToolBroker over a new domain layer.
- Keep files focused and tests close to the changed behavior.
- Update README and CHANGELOG when public behavior changes.
- Preserve installer ownership, transactional deployment, and uninstall rollback.

## Required Tests

Add focused coverage for changes to:

- Prompt Rewrite, anchor preservation, or deterministic fallback behavior
- ZCode Hooks, hook output schema, model profile selection, or SessionStart delivery
- Goal compilation, workflow expansion, tool selection, retries, or Host Agent handoff
- evidence schemas, lineage, terminal predicates, cancellation, or cleanup
- JSON config merge, install transaction, managed paths, or uninstall restoration

Before submitting:

```bash
python -m pip install -r requirements-dev.txt
python scripts/validate.py --zcode-home .
python -m pytest -q
```

## Reference Projects

Architecture research has referenced Codex1, Cairn, CyberStrike, Yaklang AID, qiushi-skill, codex-redteam-mode, and other agent-security projects. Import principles and small mechanisms only; do not copy skill collections or parallel orchestration stacks into this repository.

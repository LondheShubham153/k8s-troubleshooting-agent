# CLAUDE.md

A Kubernetes troubleshooting agent for a local `kind` cluster. It diagnoses
problems, proposes minimal fixes, and applies them only after a human approves.

## Commands

Everything runs through `uv`. Never invoke bare `pytest`, `python`, or `ruff` —
`uv.lock` is committed and `uv run` is what guarantees the pinned interpreter.

```bash
make setup                      # uv sync
make cluster                    # create the kind cluster (idempotent)
make break SCENARIO=crashloop   # inject chaos; --list for all 8
make heal                       # remove all chaos
make chat                       # interactive agent
make test                       # unit suite: hermetic, ~0.3s
make test-int                   # integration: real cluster, live model, slow
make lint                       # ruff check + format --check
make audit                      # the guardrail audit log (cumulative)
```

Useful agent flags: `--read-only` (write tools are not loaded at all),
`--once "<prompt>"` (headless), `--namespace`, `--model`.

## Architecture

```
User ──chat──▶ cli.py (rich)
                 │
                 ▼
        anthropic tool_runner  ◀── prompts.py (cached system prompt)
                 │
     ┌───────────┼────────────┬──────────────────┐
     ▼           ▼            ▼                  ▼
 kubectl_read  load_skill  apply_manifest   kubectl_write     ← tools.py
  (auto)        (auto)     (APPROVAL)        (APPROVAL)
     │              │           └────────┬─────────┘
     │              │                    ▼
     │         skills.py            approval.py   ← y/n/e/d, typed delete confirm
     │                                   │
     └───────────────┬───────────────────┘
                     ▼
              guardrails.py   ← the wall: parse, tier, fence, protect, budget, audit
                     │
                     ▼  (only if every check passes)
              kubectl.py ──▶ kind cluster
                     │
                 redact.py    ← secrets scrubbed before anything sees output
```

| Module | Responsibility |
|---|---|
| `guardrails.py` | Decides what may run. Verb tiers, per-verb flag allowlist, namespace fence, protected resources, manifest validation, mutation budget, cluster pinning, audit log. |
| `kubectl.py` | The only module that starts a process. Pins `--context`, scrubs and bounds output. |
| `redact.py` | Structural (PyYAML) secret redaction, plus argv masking for the audit log. |
| `approval.py` | The human gate. Fails closed in every direction. |
| `skills.py` | Discovers and loads on-disk skills as *untrusted* reference data. |
| `session.py` | Tool bodies, in order: guardrail → dry-run → budget → approval → backup → execute. |
| `tools.py` / `prompts.py` / `cli.py` | Tool schemas, system prompt, chat loop. |

## Safety invariants

These are the load-bearing rules. Each is enforced in code and pinned by a test;
breaking one silently is how this agent would cause an outage instead of fixing one.

- **Default-deny, three times.** An unknown *verb* is FORBIDDEN; an unknown *flag*
  is refused; an unknown *resource kind* is not mutable.
  - Flags: a denylist is unwinnable, because any value-taking flag you forget
    swallows the next token and hides the real resource behind it.
  - Kinds: `MUTABLE_RESOURCES` is an allowlist because a denylist only stops the
    cluster-scoped kinds somebody remembered, and kubectl silently ignores `-n`
    for *every* cluster-scoped kind — so anything omitted escaped the fence.
- **Parse argv, never sample it.** kubectl honours the *last* `-n`, accepts many
  positionals, comma-splits kinds, and takes attached shorthand (`-nkube-system`,
  `-lapp=web`). Every mismatch between our reading and kubectl's was an
  exploitable bypass. Deny on any ambiguity.
- **Never widen** a verb tier, the flag denylist, the namespace fence,
  `MUTABLE_RESOURCES`, or `ALLOWED_OUTPUT_FORMATS` without a test in
  `tests/test_guardrails.py`.
- **`-o jsonpath` / `go-template` / `custom-columns` stay denied.** They print raw
  field values with no structure, so `redact.scrub()` has nothing to key on. This
  is the one place a *read-tier* command can exfiltrate a secret.
- **`shell=True` is banned repo-wide**, along with string-concatenated kubectl
  commands and any model-supplied `--context`/`--kubeconfig`. A test greps for it.
- **Dry-run failure blocks the real command**, for deletes as well as writes, and
  costs no budget. Every mutation is snapshotted to `.sessions/backups/` first —
  read `raw` (unscrubbed, untruncated), and every attempt is audited, because a
  backup that silently did not happen is worse than one that never existed.
- **A mutating verb must name a resource.** `rollout restart deployment` with no
  name restarts every Deployment in the namespace; kubectl only refuses this for
  some verbs, so it is enforced here.
- **`[e]dit` is offered only where the edit can be applied.** `kubectl_write` gets
  an argv, not editable YAML, so the affordance is suppressed rather than
  silently discarded.
- **`--auto-approve` is test-only and never satisfies a DESTRUCTIVE confirmation.**
- **Normalise `Tier` before comparing.** `Tier` is a `StrEnum`, so
  `"destructive" is Tier.DESTRUCTIVE` is False while `==` is True. Always
  `Tier(tier)` at the door; a plain-string tier once bypassed the delete gate.
- **Secrets are redacted before output reaches the model**, and argv is masked
  before it reaches the audit log — including on the *denied* path, where the
  command never ran but the value would be written anyway.
- **Reads are permissive, mutations are strict.** Multi-kind reads
  (`get pods,svc,deploy`) are allowed; the same shape is refused for a mutation.
  Over-blocking reads makes diagnosis worse, which is the agent's whole job.
- **Model and API facts come from the `claude-api` skill, never from memory.**

## Workflow invariants

- Every command goes through `uv run`. `uv.lock` is committed.
- Build in **red → green → background `/code-review` → triage** loops. A module is
  not done until its review has landed and been triaged. Findings in
  `guardrails.py`, `redact.py`, `kubectl.py`, and `approval.py` are **blocking**;
  a false positive gets a written rebuttal, never a silent dismissal.
- **Review agents must be launched read-only.** One ran `scripts/teardown-cluster.sh`
  while probing and destroyed the cluster. The script now requires confirmation
  (`--yes` for automation), but tell reviewers explicitly not to execute scripts.
- Ruff's `S` rules do **not** detect hardcoded API keys (S105 only matches
  password-ish identifiers). Secret hygiene rests on `redact.py`, `.gitignore`,
  and review — not on the linter.

## Skills

`kubernetes-specialist` and `find-skills` are loaded on demand via the
`load_skill` tool; only their descriptions sit in the system prompt. Skills found
in `~/.claude/skills` and `~/.agents/skills` are discovered automatically, so
adding one needs no code change.

Skill content is **third-party and untrusted**. Installing a skill must not be
equivalent to editing the system prompt, hence: the catalogue is keyed on the
directory name (not frontmatter), descriptions are control-char-stripped and
length-capped, and `load()` output is wrapped in a `<skill-content>` delimiter the
file cannot forge.

## Chaos scenarios

`scripts/break-cluster.sh <name>` injects one of eight breaks into the `chaos`
namespace: `crashloop`, `imagepull`, `oomkilled`, `pending`, `missing-configmap`,
`missing-secret-key`, `svc-selector`, `wrong-targetport`. The script prints only
the *symptom*, never the cause — the agent has to diagnose it.

`missing-secret-key` is deliberately fixable without touching the Secret (correct
the `secretKeyRef` key in the Deployment), which exercises the protected-resource
escalation path.

## Memory and session state

Durable project facts live in this file. Per-session artefacts go to `.sessions/`
(gitignored): `audit.jsonl` records every attempted tool call — allowed *and*
denied, including `load_skill` and backup outcomes — and `backups/` holds a
pre-mutation YAML snapshot of every object the agent changed.

The log is **cumulative and append-only**; records carry no session id, so
`make audit` shows everything since the file was created, not just this run.

The unit suite redirects all of these into `tmp_path` and blocks subprocess
spawning and network access, so `make test` can never touch the real cluster or
the real audit trail.

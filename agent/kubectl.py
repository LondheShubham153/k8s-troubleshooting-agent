"""The only module that starts a process.

Contract: `run()` refuses anything `guardrails.check()` rejects, pins the kubectl
context itself (the model can never supply one), and returns output that has
already been scrubbed of secrets and bounded in size.

Failures are returned as data, not raised. A timeout or a missing binary becomes
a `Result` the agent can read and reason about; only a *guardrail refusal* raises,
because that is a control-flow decision the caller must handle explicitly.
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable
from dataclasses import dataclass

from agent import guardrails
from agent.config import Config
from agent.redact import scrub, scrub_argv

DEFAULT_LOG_TAIL = 200


@dataclass(frozen=True)
class Result:
    ok: bool
    stdout: str
    stderr: str
    returncode: int
    argv: list[str]
    truncated: bool = False

    def for_model(self) -> str:
        """Render this result as the text handed back to the model."""
        if self.ok:
            return self.stdout or "(command succeeded with no output)"
        parts = [f"command failed (exit {self.returncode})"]
        if self.stderr:
            parts.append(self.stderr)
        if self.stdout:
            parts.append(self.stdout)
        return "\n".join(parts)


def _default_exec(
    argv: list[str], *, stdin: str | None = None, timeout: int | None = None
) -> subprocess.CompletedProcess[str]:
    # S603/S607 are ignored for this module in pyproject: argv is always a list,
    # never a shell string, and has already cleared guardrails.check().
    return subprocess.run(
        argv,
        input=stdin,
        capture_output=True,
        text=True,
        errors="replace",  # a pod writing raw bytes must not crash the agent
        timeout=timeout,
        check=False,
    )


def _truncate(text: str, max_lines: int) -> tuple[str, bool]:
    lines = text.splitlines()
    if len(lines) <= max_lines:
        return text, False
    dropped = len(lines) - max_lines
    kept = "\n".join(lines[:max_lines])
    return f"{kept}\n[truncated {dropped} more line(s) — narrow the query if you need them]", True


def _apply_verb_defaults(argv: list[str]) -> list[str]:
    """Bound anything that is unbounded by default.

    `kubectl logs` with no --tail can return a gigabyte. That is both a context
    blowout and a prompt-injection vector, since log content is attacker-influenced.

    The bound has to survive every spelling kubectl accepts: `--tail 5000` (space
    form), `--tail=-1` (which means *unlimited* — precisely the case this exists to
    prevent), and a decoy like `--tailfoo` that merely starts with the same letters.
    """
    if not argv or argv[0] != "logs":
        return argv

    out: list[str] = []
    seen_tail = False
    index = 0
    while index < len(argv):
        arg = argv[index]
        name, _, inline = arg.partition("=")
        if name == "--tail":
            if inline:
                value, consumed = inline, 1
            else:
                value, consumed = (argv[index + 1] if index + 1 < len(argv) else ""), 2
            try:
                requested = int(value)
            except ValueError:
                requested = -1
            bounded = DEFAULT_LOG_TAIL if requested < 0 else min(requested, DEFAULT_LOG_TAIL)
            out.append(f"--tail={bounded}")
            seen_tail = True
            index += consumed
            continue
        out.append(arg)
        index += 1

    if not seen_tail:
        out.append(f"--tail={DEFAULT_LOG_TAIL}")
    return out


def run(
    argv: list[str],
    cfg: Config,
    *,
    dry_run: bool = False,
    stdin: str | None = None,
    manifest_validated: bool = False,
    raw: bool = False,
    _exec: Callable[..., subprocess.CompletedProcess[str]] = _default_exec,
) -> Result:
    """Run `kubectl <argv>` against the pinned cluster, or raise `Blocked`.

    `argv` is the model-supplied argument list *without* the kubectl binary and
    without any context flag — both are added here, after the guardrail check, so
    the model cannot influence targeting.

    `manifest_validated` is passed only by `apply_manifest`, which parses every
    document in the YAML and checks each kind and namespace first. It is never set
    from a model-supplied argv.

    `raw=True` skips scrubbing and truncation. It exists for one caller: the
    pre-mutation backup, which must be a faithful, re-appliable copy of the object.
    A truncated backup is invalid YAML and a scrubbed one would restore the literal
    `[REDACTED]` over real values. Raw output never reaches the model — the
    guardrail check is unchanged, and protected kinds cannot be mutated anyway.
    """
    verdict = guardrails.check(argv, cfg, manifest_validated=manifest_validated)
    if not verdict.allowed:
        guardrails.audit(
            "denied",
            argv=scrub_argv(argv),
            tier=verdict.tier.value,
            reason=verdict.reason,
            namespace=verdict.namespace,
            target=verdict.target,
        )
        raise guardrails.Blocked(verdict.reason)

    effective = _apply_verb_defaults(argv)
    if dry_run:
        # Never after a `--` separator: kubectl would hand it to the container and
        # execute for real while the caller believed it was a preview.
        cut = effective.index("--") if "--" in effective else len(effective)
        effective = [*effective[:cut], "--dry-run=server", *effective[cut:]]
    full = ["kubectl", f"--context={cfg.context}", *effective]

    try:
        completed = _exec(full, stdin=stdin, timeout=cfg.kubectl_timeout)
    except subprocess.TimeoutExpired:
        guardrails.audit("timeout", argv=scrub_argv(argv), tier=verdict.tier.value)
        return Result(
            ok=False,
            stdout="",
            stderr=f"kubectl timed out after {cfg.kubectl_timeout}s. "
            "Narrow the query (fewer resources, a shorter --tail) and try again.",
            returncode=124,
            argv=full,
        )
    except FileNotFoundError:
        return Result(
            ok=False,
            stdout="",
            stderr="kubectl binary not found on PATH.",
            returncode=127,
            argv=full,
        )
    except OSError as exc:
        return Result(
            ok=False, stdout="", stderr=f"failed to run kubectl: {exc}", returncode=1, argv=full
        )
    except Exception as exc:  # the contract is "failures are data, not tracebacks"
        return Result(
            ok=False,
            stdout="",
            stderr=f"kubectl invocation failed unexpectedly: {type(exc).__name__}: {exc}",
            returncode=1,
            argv=full,
        )

    if raw:
        stdout, truncated = completed.stdout, False
        stderr = completed.stderr
    else:
        stdout, truncated = _truncate(scrub(completed.stdout), cfg.max_output_lines)
        stderr, _ = _truncate(scrub(completed.stderr), cfg.max_output_lines)
    ok = completed.returncode == 0

    guardrails.audit(
        "executed" if not dry_run else "dry-run",
        argv=scrub_argv(argv),
        tier=verdict.tier.value,
        namespace=verdict.namespace,
        target=verdict.target,
        returncode=completed.returncode,
        ok=ok,
    )

    return Result(
        ok=ok,
        stdout=stdout,
        stderr=stderr,
        returncode=completed.returncode,
        argv=full,
        truncated=truncated,
    )

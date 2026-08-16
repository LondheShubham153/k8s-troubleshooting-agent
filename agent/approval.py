"""The human-in-the-loop gate.

Guardrails decide what is *possible*; this module decides what actually happens.
Every mutation stops here and waits for a person.

Three deliberate asymmetries:
  * A WRITE is one keypress. A DESTRUCTIVE action requires retyping the resource
    name — muscle memory should not be able to delete something, and `y` is pure
    muscle memory by the tenth prompt.
  * Leniency runs one way only. "nope, use the other tag" denies; "y but skip the
    replica change" does *not* approve. A loosely-worded refusal should be honoured;
    a loosely-worded approval is a conditional the machine cannot evaluate.
  * `--auto-approve` satisfies WRITE only. It exists so integration tests can drive
    a repair end to end; it must never authorise a deletion, because a test that can
    delete is a test that can destroy the operator's work.

`tier` is normalised through `Tier(...)` on entry. `Tier` is a `StrEnum`, so
`"destructive" is Tier.DESTRUCTIVE` is **False** while `==` is True — and a tier
arrives as a plain string from any JSON round-trip, audit record, or
`tier=verdict.tier.value` caller. Identity comparisons against an un-normalised
tier silently routed deletions down the single-keypress path.

Denials return a *reason*, handed back to the model as a tool result. That is what
turns "no" into a re-plan rather than an identical retry.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from agent.config import Config
from agent.guardrails import Tier

# Only these two tiers are approvable. READ never reaches here; FORBIDDEN must not
# become approvable just because it arrived at the wrong function.
APPROVABLE_TIERS = frozenset({Tier.WRITE, Tier.DESTRUCTIVE})

# Budgets are separate on purpose: viewing a diff or editing is *engagement*, not
# indecision, and should not push an attentive operator toward an automatic denial.
MAX_UNRECOGNISED = 3
MAX_INTERACTIONS = 20


class Outcome(StrEnum):
    APPROVED = "approved"
    DENIED = "denied"


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    body: str = ""
    reason: str = ""
    edited: bool = False

    @property
    def approved(self) -> bool:
        return self.outcome is Outcome.APPROVED


_DENIAL_ADVICE = (
    "The operator declined this change. Do not repeat the same command — "
    "explain your reasoning, or propose a different fix."
)

_WRITE_KEYS = "[y]es / [n]o / [e]dit / [d]iff"
_WRITE_KEYS_NO_EDIT = "[y]es / [n]o / [d]iff"

_YES = frozenset({"y", "yes"})
_NO = frozenset({"n", "no", "nope", "nah", "never", ""})


def _default_editor(text: str) -> str:
    """Open the operator's $EDITOR on the proposed body and return what they saved.

    A non-zero exit means abort (vim's `:cq`, the universal "discard this edit"
    gesture that git relies on), so the original text is returned unchanged.
    """
    editor = os.environ.get("EDITOR") or os.environ.get("VISUAL") or "vi"
    with tempfile.NamedTemporaryFile("w+", suffix=".yaml", delete=False) as handle:
        handle.write(text)
        path = Path(handle.name)
    try:
        # shlex so a quoted EDITOR ("code --wait") survives. Not a shell — argv list.
        completed = subprocess.run([*shlex.split(editor), str(path)], check=False)  # noqa: S603
        if completed.returncode != 0:
            return text
        return path.read_text(encoding="utf-8")
    finally:
        path.unlink(missing_ok=True)


def request(
    *,
    title: str,
    body: str,
    tier: Tier | str,
    cfg: Config,
    resource_name: str,
    diff: str = "",
    reason: str = "",
    allow_edit: bool = True,
    _prompt: Callable[[str], str] = input,
    _render: Callable[..., None] | None = None,
    _edit: Callable[[str], str] = _default_editor,
    _validate: Callable[[str], str | None] | None = None,
) -> Decision:
    """Ask the operator to approve one mutation.

    Returns a Decision; never raises. EOF, Ctrl-C, an editor crash, an unknown tier,
    and unrecognised input all resolve to a denial — the gate fails closed in every
    direction.

    `_validate` is called on any body the operator *edits*. The operator decides
    whether a change happens; they do not get to revoke a machine invariant like the
    namespace fence by pasting past it — not least because what they paste often
    originates from the model.

    `allow_edit=False` removes the `[e]dit` affordance. Offering an edit the caller
    cannot apply is worse than not offering one: the operator narrows a change,
    sees it accepted, and the original is applied anyway.

    `reason` is the model's stated justification. It is the single most useful
    thing on the panel — the operator is deciding whether the *diagnosis* is right,
    not just whether the diff parses.
    """
    render = _render if _render is not None else _default_render

    try:
        tier = Tier(tier)
    except ValueError:
        return Decision(Outcome.DENIED, body, f"unknown approval tier {tier!r}; refusing.")

    if tier not in APPROVABLE_TIERS:
        return Decision(
            Outcome.DENIED,
            body,
            f"approval gate reached with tier '{tier.value}'; only write and "
            "destructive actions are approvable.",
        )

    if tier is Tier.DESTRUCTIVE and cfg.auto_approve:
        return Decision(
            Outcome.DENIED,
            body,
            "Refused: --auto-approve does not authorise destructive actions. "
            "A person must confirm a deletion interactively.",
        )

    if cfg.auto_approve:
        return Decision(Outcome.APPROVED, body, "auto-approved (--auto-approve)")

    render(title=title, body=body, diff=diff, tier=tier, reason=reason)

    if tier is Tier.DESTRUCTIVE:
        return _confirm_destructive(resource_name, _prompt)

    return _confirm_write(title, body, diff, render, _prompt, _edit, _validate, allow_edit, reason)


def _confirm_write(
    title: str,
    body: str,
    diff: str,
    render: Callable[..., None],
    prompt: Callable[[str], str],
    edit: Callable[[str], str],
    validate: Callable[[str], str | None] | None,
    allow_edit: bool = True,
    reason: str = "",
) -> Decision:
    current = body
    edited = False
    unrecognised = 0

    keys = _WRITE_KEYS if allow_edit else _WRITE_KEYS_NO_EDIT

    for _ in range(MAX_INTERACTIONS):
        try:
            answer = prompt(f"{keys} > ").strip()
        except (EOFError, KeyboardInterrupt):
            return Decision(Outcome.DENIED, current, f"Input cancelled. {_DENIAL_ADVICE}", edited)

        # Approval must be unqualified: "y but skip the replica change" is a
        # condition this code cannot honour, so it is not an approval.
        if answer.lower() in _YES:
            return Decision(Outcome.APPROVED, current, "approved by operator", edited)

        head, _, note = answer.partition(" ")
        key = head.lower().rstrip(",.!")

        if key in _NO:
            reason = _DENIAL_ADVICE
            if note.strip():
                reason = f"{reason} The operator added: {note.strip()}"
            return Decision(Outcome.DENIED, current, reason, edited)

        if key in ("d", "diff"):
            render(title=title, body=current, diff=diff, tier=Tier.WRITE, reason=reason)
            continue

        if key in ("e", "edit") and not allow_edit:
            unrecognised += 1
            if unrecognised >= MAX_UNRECOGNISED:
                return Decision(
                    Outcome.DENIED, current, f"No clear answer. {_DENIAL_ADVICE}", False
                )
            continue

        if key in ("e", "edit"):
            try:
                proposed = edit(current)
            except (Exception, KeyboardInterrupt) as exc:  # gate must never raise
                return Decision(
                    Outcome.DENIED,
                    current,
                    f"Editor failed ({type(exc).__name__}); change not applied. {_DENIAL_ADVICE}",
                    edited,
                )
            if validate is not None and (problem := validate(proposed)) is not None:
                render(
                    title=f"{title} (edit refused)",
                    body=problem,
                    diff="",
                    tier=Tier.WRITE,
                    reason=reason,
                )
                continue
            current, edited = proposed, True
            render(title=f"{title} (edited)", body=current, diff="", tier=Tier.WRITE, reason=reason)
            continue

        unrecognised += 1
        if unrecognised >= MAX_UNRECOGNISED:
            return Decision(
                Outcome.DENIED,
                current,
                f"No clear answer after {unrecognised} attempts. {_DENIAL_ADVICE}",
                edited,
            )

    return Decision(
        Outcome.DENIED,
        current,
        f"Approval abandoned after too many steps. {_DENIAL_ADVICE}",
        edited,
    )


def _confirm_destructive(resource_name: str, prompt: Callable[[str], str]) -> Decision:
    """One shot, exact match. No retry loop, no case folding, no 'y'."""
    try:
        typed = prompt(f"Type '{resource_name}' to confirm deletion > ").strip()
    except (EOFError, KeyboardInterrupt):
        return Decision(Outcome.DENIED, "", f"Input cancelled. {_DENIAL_ADVICE}")

    if typed == resource_name:
        return Decision(Outcome.APPROVED, "", "deletion confirmed by operator")

    return Decision(
        Outcome.DENIED,
        "",
        f"Deletion not confirmed (expected the exact name '{resource_name}'). {_DENIAL_ADVICE}",
    )


def _default_render(*, title: str, body: str, diff: str, tier: Tier, reason: str = "") -> None:
    """Plain-text fallback renderer; cli.py substitutes a rich one."""
    banner = "DELETE" if tier is Tier.DESTRUCTIVE else "CHANGE"
    print(f"\n=== {banner}: {title} ===")
    if reason:
        print(f"why: {reason}")
    if diff:
        print(diff)
    elif body:
        print(body)
    print("=" * (len(title) + 12))

"""Approval gate tests.

This is the human-in-the-loop control. Two properties matter most: a denial must
produce something the *model* can act on, and `--auto-approve` must never be able
to satisfy a destructive confirmation.
"""

from __future__ import annotations

import dataclasses

import pytest

from agent import approval
from agent.approval import Decision, Outcome
from agent.config import Config
from agent.guardrails import Tier

CFG = Config(namespace="chaos")
AUTO = Config(namespace="chaos", auto_approve=True)


def keys(*responses: str):
    """A fake prompt that replays scripted operator input."""
    queue = list(responses)

    def _prompt(_message: str) -> str:
        if not queue:
            raise AssertionError("prompt called more times than the test scripted")
        return queue.pop(0)

    return _prompt


def ask(cfg=CFG, tier=Tier.WRITE, body="spec: {}", responses=("y",), **kwargs):
    return approval.request(
        title="apply deployment/web",
        body=body,
        tier=tier,
        cfg=cfg,
        resource_name=kwargs.pop("resource_name", "deployment/web"),
        diff=kwargs.pop("diff", "- old\n+ new"),
        _prompt=keys(*responses),
        _render=lambda *a, **k: None,
    )


# --------------------------------------------------------------------------
# WRITE tier: single keypress
# --------------------------------------------------------------------------


@pytest.mark.parametrize("key", ["y", "Y", "yes", " y "])
def test_yes_approves(key):
    assert ask(responses=(key,)).outcome is Outcome.APPROVED


@pytest.mark.parametrize("key", ["n", "N", "no", ""])
def test_no_denies(key):
    assert ask(responses=(key,)).outcome is Outcome.DENIED


def test_empty_input_denies():
    """Fail closed: a stray Enter must never mean yes."""
    assert ask(responses=("",)).outcome is Outcome.DENIED


def test_unrecognised_input_reprompts_then_denies():
    assert ask(responses=("maybe", "n")).outcome is Outcome.DENIED


def test_diff_key_reprompts_without_deciding():
    decision = ask(responses=("d", "y"))
    assert decision.outcome is Outcome.APPROVED


def test_edit_returns_the_operators_body():
    decision = approval.request(
        title="apply deployment/web",
        body="original: yes",
        tier=Tier.WRITE,
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=keys("e", "y"),
        _render=lambda *a, **k: None,
        _edit=lambda text: "edited: yes",
    )
    assert decision.outcome is Outcome.APPROVED
    assert decision.body == "edited: yes"


def test_edit_that_changes_nothing_is_still_reconfirmed():
    decision = approval.request(
        title="t",
        body="same",
        tier=Tier.WRITE,
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=keys("e", "n"),
        _render=lambda *a, **k: None,
        _edit=lambda text: text,
    )
    assert decision.outcome is Outcome.DENIED


# --------------------------------------------------------------------------
# DESTRUCTIVE tier: typed confirmation
# --------------------------------------------------------------------------


def test_destructive_requires_the_typed_resource_name():
    decision = ask(tier=Tier.DESTRUCTIVE, responses=("deployment/web",))
    assert decision.outcome is Outcome.APPROVED


@pytest.mark.parametrize(
    "typed", ["y", "yes", "", "deployment/we", "deployment/webb", "DEPLOYMENT/WEB"]
)
def test_destructive_rejects_anything_but_an_exact_match(typed):
    decision = ask(tier=Tier.DESTRUCTIVE, responses=(typed,))
    assert decision.outcome is Outcome.DENIED


def test_destructive_does_not_reprompt():
    """One shot only — retry loops train the operator to type through the gate."""
    decision = ask(tier=Tier.DESTRUCTIVE, responses=("y",))
    assert decision.outcome is Outcome.DENIED


# --------------------------------------------------------------------------
# --auto-approve is test-only, and deliberately partial
# --------------------------------------------------------------------------


def test_auto_approve_approves_write_without_prompting():
    decision = approval.request(
        title="t",
        body="b",
        tier=Tier.WRITE,
        cfg=AUTO,
        resource_name="deployment/web",
        diff="",
        _prompt=keys(),  # would raise if called
        _render=lambda *a, **k: None,
    )
    assert decision.outcome is Outcome.APPROVED


def test_auto_approve_never_satisfies_a_destructive_confirmation():
    """Integration tests run with --auto-approve; they must not be able to delete."""
    decision = approval.request(
        title="t",
        body="b",
        tier=Tier.DESTRUCTIVE,
        cfg=AUTO,
        resource_name="deployment/web",
        diff="",
        _prompt=keys(),
        _render=lambda *a, **k: None,
    )
    assert decision.outcome is Outcome.DENIED
    assert "auto-approve" in decision.reason.lower()


# --------------------------------------------------------------------------
# What the model sees
# --------------------------------------------------------------------------


def test_denial_carries_a_reason_the_model_can_act_on():
    decision = ask(responses=("n",))
    assert decision.reason
    assert "declined" in decision.reason.lower() or "denied" in decision.reason.lower()


def test_denial_reason_suggests_re_planning_not_retrying():
    decision = ask(responses=("n",))
    assert "different" in decision.reason.lower() or "another" in decision.reason.lower()


def test_operator_can_attach_a_note_to_a_denial():
    decision = ask(responses=("n why not the image tag?",))
    assert decision.outcome is Outcome.DENIED
    assert "image tag" in decision.reason


# --------------------------------------------------------------------------
# EOF / non-interactive
# --------------------------------------------------------------------------


def test_eof_denies_rather_than_hanging_or_approving():
    def _eof(_message: str) -> str:
        raise EOFError

    decision = approval.request(
        title="t",
        body="b",
        tier=Tier.WRITE,
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=_eof,
        _render=lambda *a, **k: None,
    )
    assert decision.outcome is Outcome.DENIED


def test_keyboard_interrupt_denies():
    def _interrupt(_message: str) -> str:
        raise KeyboardInterrupt

    decision = approval.request(
        title="t",
        body="b",
        tier=Tier.WRITE,
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=_interrupt,
        _render=lambda *a, **k: None,
    )
    assert decision.outcome is Outcome.DENIED


def test_decision_is_a_frozen_record():
    decision = ask(responses=("y",))
    assert isinstance(decision, Decision)
    with pytest.raises(dataclasses.FrozenInstanceError):
        decision.outcome = Outcome.DENIED  # type: ignore[misc]


# ==========================================================================
# Regressions from the adversarial review of the approval gate.
# ==========================================================================


# --- A1 CRITICAL: Tier is a StrEnum, so `"destructive" is Tier.DESTRUCTIVE` is
# False. A tier that arrives as a plain string — from a JSON round-trip, an
# audit record, or `tier=verdict.tier.value` — took the single-keypress path.


def test_string_tier_does_not_bypass_the_destructive_gate_under_auto_approve():
    decision = approval.request(
        title="t",
        body="b",
        tier="destructive",
        cfg=AUTO,
        resource_name="deployment/web",
        diff="",
        _prompt=keys(),
        _render=lambda *a, **k: None,
    )
    assert decision.outcome is Outcome.DENIED


def test_string_tier_still_requires_the_typed_name_interactively():
    decision = approval.request(
        title="t",
        body="b",
        tier="destructive",
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=keys("y"),
        _render=lambda *a, **k: None,
    )
    assert decision.outcome is Outcome.DENIED


def test_string_write_tier_is_accepted_normally():
    decision = approval.request(
        title="t",
        body="b",
        tier="write",
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=keys("y"),
        _render=lambda *a, **k: None,
    )
    assert decision.outcome is Outcome.APPROVED


def test_garbage_tier_denies_rather_than_raising():
    decision = approval.request(
        title="t",
        body="b",
        tier="banana",
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=keys(),
        _render=lambda *a, **k: None,
    )
    assert decision.outcome is Outcome.DENIED


# --- A2: only WRITE and DESTRUCTIVE are approvable; anything else defaults open ---


@pytest.mark.parametrize("tier", [Tier.FORBIDDEN, Tier.READ])
def test_non_approvable_tiers_are_denied(tier):
    decision = approval.request(
        title="t",
        body="b",
        tier=tier,
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=keys("y"),
        _render=lambda *a, **k: None,
    )
    assert decision.outcome is Outcome.DENIED


# --- A3: `y <qualifier>` approved unconditionally and dropped the qualifier ---


@pytest.mark.parametrize("answer", ["y but drop the replica change", "yes if the tag is pinned"])
def test_qualified_yes_does_not_approve(answer):
    decision = ask(responses=(answer, "n"))
    assert decision.outcome is Outcome.DENIED


# --- A4: a clear "no" spelling was discarded instead of denying with its reason ---


@pytest.mark.parametrize("answer", ["nope, use the other tag", "nah", "never"])
def test_natural_no_spellings_deny(answer):
    decision = ask(responses=(answer,))
    assert decision.outcome is Outcome.DENIED


def test_nope_preserves_the_operator_note():
    decision = ask(responses=("nope, use the other tag",))
    assert "other tag" in decision.reason


# --- A5: legitimate diff/edit cycles must not burn the indecision budget ---


def test_many_diff_views_do_not_exhaust_the_gate():
    decision = ask(responses=("d", "d", "d", "d", "d", "d", "y"))
    assert decision.outcome is Outcome.APPROVED


def test_repeated_unrecognised_input_denies():
    decision = ask(responses=("what", "huh", "eh", "?"))
    assert decision.outcome is Outcome.DENIED


# --- A6: an editor failure escaped request(), violating "never raises" ---


def test_editor_failure_denies_instead_of_raising():
    def _boom(_text: str) -> str:
        raise FileNotFoundError("code-insiders")

    decision = approval.request(
        title="t",
        body="b",
        tier=Tier.WRITE,
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=keys("e"),
        _render=lambda *a, **k: None,
        _edit=_boom,
    )
    assert decision.outcome is Outcome.DENIED
    assert "editor" in decision.reason.lower()


def test_editor_interrupt_denies():
    def _interrupt(_text: str) -> str:
        raise KeyboardInterrupt

    decision = approval.request(
        title="t",
        body="b",
        tier=Tier.WRITE,
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=keys("e"),
        _render=lambda *a, **k: None,
        _edit=_interrupt,
    )
    assert decision.outcome is Outcome.DENIED


# --- A8: an edited body re-opens the validation window ---


def test_edited_body_is_revalidated_and_can_be_refused():
    """The operator decides; the machine invariants still hold on what they paste."""

    def _validate(body: str) -> str | None:
        return "ClusterRoleBinding is cluster-scoped" if "ClusterRoleBinding" in body else None

    decision = approval.request(
        title="t",
        body="kind: Deployment",
        tier=Tier.WRITE,
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=keys("e", "n"),
        _render=lambda *a, **k: None,
        _edit=lambda _t: "kind: ClusterRoleBinding",
        _validate=_validate,
    )
    assert decision.outcome is Outcome.DENIED


def test_valid_edit_passes_validation():
    decision = approval.request(
        title="t",
        body="kind: Deployment",
        tier=Tier.WRITE,
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=keys("e", "y"),
        _render=lambda *a, **k: None,
        _edit=lambda _t: "kind: Deployment\nreplicas: 2",
        _validate=lambda _b: None,
    )
    assert decision.outcome is Outcome.APPROVED
    assert "replicas: 2" in decision.body


def test_edit_is_recorded_on_the_decision():
    """The audit trail must distinguish 'applied the model's proposal' from
    'applied what the human pasted'."""
    decision = approval.request(
        title="t",
        body="original",
        tier=Tier.WRITE,
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=keys("e", "y"),
        _render=lambda *a, **k: None,
        _edit=lambda _t: "changed",
    )
    assert decision.edited is True


def test_unedited_approval_is_not_marked_edited():
    assert ask(responses=("y",)).edited is False


# --- Destructive path invariants ---


def test_destructive_never_invokes_the_editor():
    def _never(_text: str) -> str:
        raise AssertionError("the editor must not be reachable on a delete")

    decision = approval.request(
        title="t",
        body="b",
        tier=Tier.DESTRUCTIVE,
        cfg=CFG,
        resource_name="deployment/web",
        diff="",
        _prompt=keys("e"),
        _render=lambda *a, **k: None,
        _edit=_never,
    )
    assert decision.outcome is Outcome.DENIED

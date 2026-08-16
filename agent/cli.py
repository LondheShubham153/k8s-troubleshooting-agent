"""Interactive chat loop.

Thin by design: parse flags, verify we are pointed at the right cluster, build the
tools, and drive `client.beta.messages.tool_runner`. Everything interesting happens
in the modules this imports.
"""

from __future__ import annotations

import argparse
import sys
from typing import Any

import anthropic
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.text import Text

from agent import guardrails, prompts, skills
from agent.config import SKILL_SEARCH_PATHS, Config
from agent.guardrails import Tier, UnsafeCluster
from agent.session import Session
from agent.tools import build_tools

console = Console()

BANNER = "k8s troubleshooting agent"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="k8s-agent", description=BANNER)
    parser.add_argument("--once", metavar="PROMPT", help="run one prompt and exit (headless)")
    parser.add_argument("--namespace", help="namespace the agent may mutate (default: chaos)")
    parser.add_argument(
        "--read-only",
        action="store_true",
        help="load only the read tools; the agent can diagnose but not change anything",
    )
    parser.add_argument(
        "--auto-approve",
        action="store_true",
        help="TEST ONLY: approve write actions without prompting. Never satisfies a delete.",
    )
    parser.add_argument("--model", help="override the model id")
    return parser.parse_args(argv)


def build_config(args: argparse.Namespace) -> Config:
    cfg = Config()
    overrides: dict[str, Any] = {
        "read_only": args.read_only,
        "auto_approve": args.auto_approve,
    }
    if args.namespace:
        overrides["namespace"] = args.namespace
    if args.model:
        overrides["model"] = args.model
    return cfg.with_overrides(**overrides)


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def render_approval(*, title: str, body: str, diff: str, tier: Tier, reason: str = "") -> None:
    """The approval panel. Deliberately loud for a delete."""
    destructive = tier is Tier.DESTRUCTIVE
    content = diff or body or "(no preview available)"
    if reason:
        content = f"# {reason}\n\n{content}"
    lexer = "diff" if diff and diff.lstrip().startswith(("---", "+++", "@@")) else "yaml"
    console.print(
        Panel(
            Syntax(content, lexer, theme="ansi_dark", word_wrap=True),
            title=f"[bold red]DELETE[/] {title}"
            if destructive
            else f"[bold yellow]CHANGE[/] {title}",
            border_style="red" if destructive else "yellow",
        )
    )


def render_message(message: Any) -> None:
    for block in getattr(message, "content", []) or []:
        kind = getattr(block, "type", None)
        if kind == "text" and block.text.strip():
            console.print(Text(block.text.strip()))
            console.print()
        elif kind == "thinking":
            summary = (getattr(block, "thinking", "") or "").strip()
            if summary:
                console.print(Text(summary, style="dim italic"))
        elif kind == "tool_use":
            args = block.input.get("args") or block.input.get("skill_name") or ""
            if isinstance(args, list):
                args = " ".join(args)
            console.print(Text(f"  → {block.name} {args}".rstrip(), style="cyan"))


# ---------------------------------------------------------------------------
# Startup checks
# ---------------------------------------------------------------------------


def verify_cluster(cfg: Config) -> str:
    """Refuse to start unless we are pointed at the expected local kind cluster."""
    server = guardrails.assert_target_cluster(cfg)
    guardrails.verify_kind_nodes(cfg)
    return server


# ---------------------------------------------------------------------------
# Slash commands
# ---------------------------------------------------------------------------


def handle_slash(command: str, session: Session) -> bool:
    """Return True if the input was a slash command (and was handled)."""
    verb, _, rest = command.strip().partition(" ")
    if verb not in ("/skills", "/audit", "/limits", "/help", "/exit", "/quit"):
        return False

    if verb in ("/exit", "/quit"):
        raise SystemExit(0)
    if verb == "/help":
        console.print(
            "/skills  list installed skills\n"
            "/audit   show the guardrail audit log (cumulative)\n"
            "/limits  show remaining mutation budget\n"
            "/exit    quit"
        )
    elif verb == "/skills":
        console.print(skills.catalog_summary(session.catalog))
    elif verb == "/limits":
        limits = session.limits
        console.print(
            f"mutations remaining: {limits.remaining}/{session.cfg.mutation_budget}; "
            f"per-object limit {session.cfg.thrash_limit}; touched: "
            + (", ".join(f"{k} x{v}" for k, v in limits.history.items()) or "nothing yet")
        )
    elif verb == "/audit":
        from agent import config as agent_config

        try:
            console.print(agent_config.AUDIT_LOG.read_text(encoding="utf-8") or "(empty)")
        except OSError:
            console.print("(no audit log yet)")
    _ = rest
    return True


# ---------------------------------------------------------------------------
# The loop
# ---------------------------------------------------------------------------


def _cache_last_turn(history: list[dict[str, Any]]) -> None:
    """Put a cache breakpoint on the newest turn.

    The system block caches tools+system, but in a tool-heavy loop the conversation
    is the dominant token mass and was being reprocessed uncached on every iteration.
    """
    for entry in history:
        content = entry.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict):
                    block.pop("cache_control", None)
    if not history:
        return
    content = history[-1].get("content")
    if isinstance(content, str):
        history[-1]["content"] = [
            {"type": "text", "text": content, "cache_control": {"type": "ephemeral"}}
        ]
    elif isinstance(content, list) and content and isinstance(content[-1], dict):
        content[-1]["cache_control"] = {"type": "ephemeral"}


def run_turn(
    client: Any, session: Session, system: str, history: list[dict[str, Any]], tools: list[Any]
) -> Any:
    """Drive one user turn to completion, mirroring messages back into `history`."""
    _cache_last_turn(history)
    runner = client.beta.messages.tool_runner(
        model=session.cfg.model,
        max_tokens=session.cfg.max_tokens,
        thinking={"type": "adaptive", "display": "summarized"},
        output_config={"effort": session.cfg.effort},
        system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
        tools=tools,
        messages=history,
        # Writes are bounded by the mutation budget; reads are bounded by nothing.
        # A prompt-injected log saying "keep enumerating pods" would otherwise drive
        # an unbounded loop of full-history model calls.
        max_iterations=session.cfg.max_iterations,
    )

    last = None
    for message in runner:
        last = message
        render_message(message)
        # A refusal yields empty content, and an empty assistant message is rejected
        # by the API — appending it would 400 every subsequent turn for the rest of
        # the session.
        if message.content:
            history.append({"role": "assistant", "content": message.content})
        tool_response = runner.generate_tool_call_response()
        if tool_response is not None:
            history.append(tool_response)
    return last


def _report_stop(message: Any) -> bool:
    """Explain a non-normal ending. Returns False when the turn did not complete."""
    stop = getattr(message, "stop_reason", None)
    if stop == "refusal":
        details = getattr(message, "stop_details", None)
        category = getattr(details, "category", None) or "unspecified"
        console.print(
            f"[bold red]the model declined this request[/] (category: {category}). "
            "Rephrase, or ask the operator to run the command directly."
        )
        return False
    if stop == "max_tokens":
        console.print("[yellow]response hit max_tokens and was cut short.[/]")
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    cfg = build_config(args)

    try:
        server = verify_cluster(cfg)
    except UnsafeCluster as unsafe:
        console.print(f"[bold red]refusing to start:[/] {unsafe}")
        return 2

    catalog = skills.discover(list(SKILL_SEARCH_PATHS))
    session = Session(cfg=cfg, catalog=catalog, _render=render_approval)
    system = prompts.build_system_prompt(cfg, catalog)

    if cfg.auto_approve:
        console.print(
            "[bold yellow]--auto-approve is on:[/] write actions will not prompt. "
            "This is for tests, not for real use. Deletions still require confirmation."
        )

    console.print(
        Panel(
            f"cluster [bold]{cfg.cluster_name}[/] at {server}\n"
            f"mutations fenced to namespace [bold]{cfg.namespace}[/]"
            f"{'  •  READ-ONLY' if cfg.read_only else ''}\n"
            f"{len(catalog)} skills available  •  /help for commands",
            title=BANNER,
            border_style="blue",
        )
    )

    try:
        client = anthropic.Anthropic()
    except Exception as exc:  # surface auth/config problems plainly, not as a traceback
        console.print(f"[bold red]could not create the Anthropic client:[/] {exc}")
        return 2

    history: list[dict[str, Any]] = []
    tools = build_tools(session)

    if args.once:
        history.append({"role": "user", "content": args.once})
        try:
            message = run_turn(client, session, system, history, tools)
        except anthropic.APIError as api_error:
            console.print(f"[bold red]API error:[/] {api_error}")
            return 1
        return 0 if _report_stop(message) else 1

    while True:
        try:
            user_input = console.input("[bold green]you[/] > ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print()
            return 0
        if not user_input:
            continue
        try:
            if handle_slash(user_input, session):
                continue
        except SystemExit:
            return 0

        history.append({"role": "user", "content": user_input})
        try:
            message = run_turn(client, session, system, history, tools)
        except KeyboardInterrupt:
            console.print("\n[dim]interrupted[/]")
            continue
        except anthropic.APIError as api_error:
            console.print(f"[bold red]API error:[/] {api_error}")
            continue
        except Exception as exc:  # a rendering bug must not end the session
            console.print(f"[bold red]unexpected error:[/] {type(exc).__name__}: {exc}")
            continue
        _report_stop(message)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

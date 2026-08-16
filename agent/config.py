"""Runtime configuration. Values here are set once at startup and never by the model.

Anything the agent could influence at runtime belongs in guardrails.py, not here.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SESSION_DIR = PROJECT_ROOT / ".sessions"
BACKUP_DIR = SESSION_DIR / "backups"
AUDIT_LOG = SESSION_DIR / "audit.jsonl"

# Where skills are discovered, in priority order. First match wins on name collision.
SKILL_SEARCH_PATHS: tuple[Path, ...] = (
    Path.home() / ".claude" / "skills",
    Path.home() / ".agents" / "skills",
)


def _env_str(name: str, default: str) -> str:
    """Read a string env var, treating blank as unset.

    `os.environ.get(name, default)` returns "" for an exported-but-empty variable,
    which would set an empty namespace fence. Blank means "not configured".
    """
    raw = os.environ.get(name, "")
    return raw.strip() or default


def _env_int(name: str, default: int, *, minimum: int = 1, maximum: int = 100) -> int:
    """Read an int env var, clamped.

    Clamping matters: `K8S_AGENT_MUTATION_BUDGET=999999` would otherwise disable the
    blast-radius breaker entirely, which is the one control an operator is most
    likely to raise "just for this session" and then forget about.
    """
    raw = os.environ.get(name, "")
    if not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(minimum, min(value, maximum))


@dataclass(frozen=True)
class Config:
    """Immutable per-session settings."""

    cluster_name: str = field(
        default_factory=lambda: _env_str("K8S_AGENT_CLUSTER", "k8s-agent-demo")
    )
    namespace: str = field(default_factory=lambda: _env_str("K8S_AGENT_NAMESPACE", "chaos"))
    model: str = field(default_factory=lambda: _env_str("K8S_AGENT_MODEL", "claude-opus-5"))
    effort: str = field(default_factory=lambda: _env_str("K8S_AGENT_EFFORT", "high"))
    mutation_budget: int = field(default_factory=lambda: _env_int("K8S_AGENT_MUTATION_BUDGET", 10))
    thrash_limit: int = field(
        default_factory=lambda: _env_int("K8S_AGENT_THRASH_LIMIT", 3, maximum=10)
    )
    max_tokens: int = 16000
    max_iterations: int = 25
    kubectl_timeout: int = 30
    max_output_lines: int = 300
    read_only: bool = False
    auto_approve: bool = False

    @property
    def backup_dir(self) -> Path:
        return BACKUP_DIR

    @property
    def context(self) -> str:
        """The kubectl context this session is pinned to. Never model-supplied."""
        return f"kind-{self.cluster_name}"

    def with_overrides(self, **kwargs: object) -> Config:
        from dataclasses import replace

        return replace(self, **kwargs)  # type: ignore[arg-type]


DEFAULT_CONFIG = Config()

"""Scrub secret material out of kubectl output before anything else sees it.

Applied to every tool result, so secrets never reach the model, the API request,
the terminal transcript, or the audit log.

Two competing failure modes, and both matter:
  * Under-redaction leaks credentials into a third party's logs.
  * Over-redaction hides the bug — a ConfigMap value or a pod status line that
    got mangled is a diagnosis the agent can no longer make.

So redaction is *kind-aware*: `data:` is scrubbed inside a Secret and left alone
inside a ConfigMap. Keys are always preserved, because "which keys exist" is
exactly what you need to debug a wrong `secretKeyRef`.

**Structural first.** An earlier line-based version leaked in five distinct ways —
block scalars, quoted keys, flow mappings, list-nested Secrets, and the
`last-applied-configuration` annotation (which carries a full second copy of the
Secret as an escaped JSON string). Each was a case where a regex fell out of the
`data:` block early and silently unmasked everything after it. Parsing the
document and walking the object graph turns all of those from fail-open into
fail-closed. The regex path survives only as a fallback for output that is not
valid YAML.

**This module is not sufficient on its own.** `kubectl -o jsonpath={.data.password}`
prints a bare base64 value with no structure to key on. That is stopped in
`guardrails.ALLOWED_OUTPUT_FORMATS`, not here.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

PLACEHOLDER = "[REDACTED]"

# Fields that hold secret material on a Secret object.
_SECRET_FIELDS = ("data", "stringData")

# Carries a verbatim copy of the applied object — including its data — as a string.
_LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"

# A document is secret-bearing if it declares kind: Secret (YAML or JSON form).
_SECRET_KIND = re.compile(
    r'^\s*(?:-\s+)?kind:\s*["\']?Secret["\']?\s*$|"kind"\s*:\s*"Secret"',
    re.MULTILINE,
)

_DOC_SEPARATOR = re.compile(r"^---\s*$", re.MULTILINE)

# Fallback line-based redaction, used only when the document will not parse.
_STRINGDATA_BLOCK = re.compile(r"^(\s*(?:-\s+)?)(stringData):\s*$")
_ANYDATA_BLOCK = re.compile(r"^(\s*(?:-\s+)?)(data|stringData):\s*$")
_DATA_ENTRY = re.compile(r"""^(\s+)(["']?[\w.\-/]+["']?):\s*(\S.*)$""")

# Patterns that are secret-shaped regardless of context.
_ALWAYS = (
    # JWTs / any header.payload.signature triple
    re.compile(r"\beyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}"),
    # Anthropic and OpenAI style API keys
    re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}"),
    # Bearer tokens and basic-auth headers
    re.compile(r"(?i)(authorization\s*:\s*)(bearer\s+|basic\s+)?\S+"),
    # Kubernetes service-account tokens
    re.compile(r"\bey[A-Za-z0-9_\-]{30,}"),
)


# ---------------------------------------------------------------------------
# Structural path
# ---------------------------------------------------------------------------


def _redact_node(node: Any) -> Any:
    """Walk a parsed document, redacting secret material wherever it appears.

    Recurses into `items` so a `kind: List` of Secrets is handled, and strips the
    last-applied annotation on *every* object — it is a second copy of whatever
    was applied, and the agent never needs it.
    """
    if isinstance(node, list):
        return [_redact_node(item) for item in node]
    if not isinstance(node, dict):
        return node

    result: dict[Any, Any] = {}
    is_secret = str(node.get("kind", "")).lower() == "secret"

    for key, value in node.items():
        if key == "metadata" and isinstance(value, dict):
            result[key] = _redact_metadata(value)
        elif key == "stringData" and isinstance(value, dict):
            # stringData exists only on a Secret — always secret material.
            result[key] = dict.fromkeys(value, PLACEHOLDER)
        elif is_secret and key in _SECRET_FIELDS and isinstance(value, dict):
            result[key] = dict.fromkeys(value, PLACEHOLDER)
        else:
            result[key] = _redact_node(value)
    return result


def _redact_metadata(metadata: dict[Any, Any]) -> dict[Any, Any]:
    annotations = metadata.get("annotations")
    if not isinstance(annotations, dict) or _LAST_APPLIED not in annotations:
        return {k: _redact_node(v) for k, v in metadata.items()}
    cleaned = dict(metadata)
    cleaned["annotations"] = {**annotations, _LAST_APPLIED: PLACEHOLDER}
    return cleaned


def _structural_scrub(text: str) -> str | None:
    """Parse, redact, and re-emit. Returns None when the text will not parse."""
    try:
        documents = list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        return None

    if not documents or not any(isinstance(d, dict) for d in documents):
        return None

    redacted = [_redact_node(doc) for doc in documents]
    try:
        return yaml.safe_dump_all(redacted, default_flow_style=False, sort_keys=True)
    except yaml.YAMLError:
        return None


# ---------------------------------------------------------------------------
# Fallback line-based path
# ---------------------------------------------------------------------------


def _redact_yaml_data_blocks(doc: str, *, include_data: bool) -> str:
    """Replace values under a `data:`/`stringData:` mapping, keeping the keys.

    The block ends on *dedent*, not on a line that fails to look like `key: value`.
    That distinction is the whole finding: terminating on an unmatched line meant a
    block scalar, a quoted key, or a wrapped value silently unmasked the remainder.
    """
    header = _ANYDATA_BLOCK if include_data else _STRINGDATA_BLOCK
    out: list[str] = []
    block_indent: int | None = None

    for line in doc.splitlines(keepends=True):
        stripped = line.rstrip("\n")

        if block_indent is None:
            match = header.match(stripped)
            if match:
                block_indent = len(match.group(1))
            out.append(line)
            continue

        if not stripped.strip():
            out.append(line)
            continue

        indent = len(stripped) - len(stripped.lstrip())
        if indent <= block_indent:
            block_indent = None
            out.append(line)
            continue

        newline = "\n" if line.endswith("\n") else ""
        entry = _DATA_ENTRY.match(stripped)
        if entry:
            out.append(f"{entry.group(1)}{entry.group(2)}: {PLACEHOLDER}{newline}")
        # A continuation line inside the block (block-scalar body, wrapped value)
        # is dropped entirely rather than emitted — it is pure secret material.
    return "".join(out)


def _fallback_scrub(text: str) -> str:
    parts = _DOC_SEPARATOR.split(text)
    separators = _DOC_SEPARATOR.findall(text)
    rebuilt = [
        _redact_yaml_data_blocks(part, include_data=bool(_SECRET_KIND.search(part)))
        for part in parts
    ]
    result = rebuilt[0]
    for sep, chunk in zip(separators, rebuilt[1:], strict=False):
        result += sep + chunk
    return result


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def scrub(text: str | None) -> str:
    """Return `text` with secret material replaced by `[REDACTED]`.

    Safe on non-YAML input: plain kubectl table output passes through byte-identical.
    """
    if not text:
        return ""

    if _SECRET_KIND.search(text) or _LAST_APPLIED in text or "stringData" in text:
        result = _structural_scrub(text)
        if result is None:
            result = _fallback_scrub(text)
    else:
        result = text

    for pattern in _ALWAYS:
        if pattern.groups:
            result = pattern.sub(lambda m: (m.group(1) or "") + PLACEHOLDER, result)
        else:
            result = pattern.sub(PLACEHOLDER, result)

    return result


# Flags whose *value* is secret-bearing by construction, whatever it is named.
_SECRET_VALUE_FLAGS = frozenset(
    {
        "--from-literal",
        "--from-env-file",
        "--from-file",
        "-p",
        "--patch",
    }
)

_SECRET_NAME = re.compile(r"(?i)(pass|pwd|secret|token|key|cred|auth)")


def scrub_argv(argv: list[str]) -> list[str]:
    """Scrub an argument list before it is written to the audit log.

    Secrets reach argv through `--from-literal=pw=…`, `set env NAME=value`, and
    `-p '{"stringData":…}'`. The audit log is a security artefact and must not
    become the one place the plaintext is durably stored — least of all on the
    *denied* path, where the command never ran but the value is written anyway.
    """
    masked: list[str] = []
    for arg in argv:
        head, sep, value = arg.partition("=")
        if not sep or not value:
            masked.append(scrub(arg))
            continue
        if head in _SECRET_VALUE_FLAGS or _SECRET_NAME.search(head):
            masked.append(f"{head}={PLACEHOLDER}")
            continue
        # `--from-literal=pw=x` nests one assignment inside another.
        inner_key, inner_sep, inner_value = value.partition("=")
        if inner_sep and inner_value and _SECRET_NAME.search(inner_key):
            masked.append(f"{head}={inner_key}={PLACEHOLDER}")
            continue
        masked.append(scrub(arg))
    return masked

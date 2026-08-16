.PHONY: setup cluster clean-cluster break heal chat test test-int lint fmt audit help
.DEFAULT_GOAL := help

SCENARIO ?= crashloop
CLUSTER ?= $(or $(K8S_AGENT_CLUSTER),k8s-agent-demo)

help:  ## Show this help
	@grep -E '^[a-z-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

setup:  ## Install dependencies into the uv venv (creates it if absent)
	uv sync

cluster:  ## Create the local kind cluster (idempotent)
	./scripts/setup-cluster.sh

clean-cluster:  ## Delete the local kind cluster (asks for confirmation)
	@printf 'Delete kind cluster "%s"? [y/N] ' "$(CLUSTER)"; \
	read -r reply; \
	case "$$reply" in [yY]) ./scripts/teardown-cluster.sh ;; *) echo "aborted." ;; esac

break:  ## Inject a chaos scenario: make break SCENARIO=crashloop
	./scripts/break-cluster.sh $(SCENARIO)

heal:  ## Remove all injected chaos (deletes the chaos namespace)
	./scripts/break-cluster.sh --clean

chat:  ## Start the interactive troubleshooting agent
	uv run python -m agent

test:  ## Run the fast, hermetic unit suite
	uv run pytest

test-int:  ## Run integration tests against the real kind cluster
	uv run pytest -m integration -v

lint:  ## Lint and format-check
	uv run ruff check .
	uv run ruff format --check .

fmt:  ## Auto-format
	uv run ruff format .
	uv run ruff check --fix .

audit:  ## Show the guardrail audit log (cumulative, append-only)
	@cat .sessions/audit.jsonl 2>/dev/null || echo "no audit log yet"

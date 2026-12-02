# VERITAS-Agent

**Verifiable, Evaluable, Resilient Inter-protocol Task Orchestration for Agentic Systems**

VERITAS-Agent is a Python research prototype for coordinating operational change requests through LangGraph, a Model Context Protocol (MCP) tool service, an A2A-style risk specialist, and human approval gates.

> **Status: development prototype — not production-ready.** Use only synthetic records and isolated local environments. Do not connect this project to production infrastructure or use its demo workflow to authorize real operational changes.

## Architecture

```mermaid
flowchart TD
    U[Client] --> API[FastAPI control plane]
    API --> G[LangGraph workflow]
    G --> R[A2A-style risk specialist]
    G --> M[MCP tool server]
    G --> H{Human approval required?}
    H -->|Approve| M
    H -->|Reject| X[Rejected]
    M --> DB[(SQLite registry and idempotency ledger)]
    G --> CP[(LangGraph checkpoint)]
```

The specialist endpoint is a small JSON-RPC-style implementation, not a complete or standards-certified A2A implementation. It uses HS256 shared-secret signatures rather than asymmetric identity.

## What is included

- Stateful orchestration and checkpoint-backed HITL pause/resume.
- Fail-closed bearer-token protection on control-plane routes.
- Short-lived, signed MCP approval tokens bound to the approver, run, change, scope, expiry, idempotency key and reviewed-change fingerprint.
- Independent MCP-side token verification and transactional idempotency.
- Local policy floor for high/critical changes, regardless of a specialist's risk response.
- Full signed agent-card verification and configured-origin validation before specialist RPC calls.
- Regression tests and GitHub Actions checks for pytest and Ruff.

## Quick start

Requirements: Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/viswa485/veritas-_Multi-agent.git
cd veritas-_Multi-agent/veritas-agent
uv sync --extra dev
cp .env.example .env
```

Edit `.env` and replace all four secret placeholders with separate random values. Generate each using:

```bash
openssl rand -hex 32
```

Load the values into each service terminal before starting it:

```bash
set -a; source .env; set +a
```

Run the automated checks:

```bash
uv run pytest -q
uv run ruff check .
```

See the [detailed setup, service commands, configuration, test scope and limitations](veritas-agent/README.md).

## Repository layout

- `veritas-agent/src/veritas/` — API, configuration, orchestration, planning and evaluation code.
- `veritas-agent/services/` — MCP tool service and A2A-style risk specialist.
- `veritas-agent/tests/` — API, workflow, security and idempotency regression tests.
- `.github/workflows/ci.yml` — pull-request and main-branch test/lint workflow.

## Verification

The latest completed GitHub Actions run (run 108) passed **17 tests on Python 3.12** and **17 tests on Python 3.13**. Ruff passed on both versions. Pytest emitted one non-blocking upstream Starlette/AnyIO deprecation warning. The workflow runs both checks on pull requests and pushes to `main`.

## Production gaps

The current controls are meaningful hardening for a prototype, not proof of production readiness. Still required are per-user identity and RBAC, managed key lifecycle and asymmetric trust, authentication/authorization for MCP read/resource surfaces, durable A2A task storage, database migrations/backups/retention, rate limiting, structured audit and telemetry, health/readiness endpoints, automated vulnerability scanning, a committed dependency lockfile, protocol conformance tests, and deployment hardening. The A2A RPC endpoint now requires short-lived, change-scoped bearer tokens. Dependabot is configured for weekly dependency and GitHub Actions updates.

The evaluation harness uses mocked service boundaries. Its metrics must not be presented as live-system reliability or safety guarantees.

## License

No license file is included. All rights remain reserved by the copyright holder unless a license is added.

# VERITAS-Agent

**Verifiable, Evaluable, Resilient Inter-protocol Task-orchestration for Agentic Systems**

[![CI](https://github.com/viswa485/veritas-_Multi-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/viswa485/veritas-_Multi-agent/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](veritas-agent/LICENSE)

VERITAS-Agent is a **security-hardened research prototype** for checkpointed, human-supervised agent workflows. It demonstrates structured intake, protocol-separated tool access, independent risk assessment, policy validation, authenticated human approval, action-scoped execution permits, durable local checkpoints and repeatable offline evaluation.

> **Important scope boundary:** this project is not a production change-management service. The included MCP registry is a local SQLite demonstration database; the risk specialist is rule-based; the benchmark mocks MCP/A2A calls; and the API's configured bearer-token map is a local authentication mechanism, not an enterprise identity provider. Do not connect this prototype to real production infrastructure.

## What is implemented

| Area | Current implementation |
|---|---|
| Control plane | FastAPI run creation, run status, readiness/liveness and authenticated resume API |
| Orchestration | LangGraph graph with deterministic validation, risk routing and SQLite checkpoints |
| LLM planning | LangChain structured extraction/tool selection when configured; deterministic fallback for offline mode |
| Tool integration | FastMCP Streamable HTTP service with a separate service token |
| Specialist delegation | A2A-style Agent Card, RS256 JWS verification, authenticated JSON-RPC endpoint and persisted task records |
| Human approval | Reviewer identity mapped from an API bearer token; reviewer allowlist; checkpoint/resume |
| Mutation guard | Short-lived RS256 permit scoped to run, change ID, action, risk and reviewer-comment digest; independently verified by MCP |
| State change | SQLite transaction, unique idempotency key and execution audit event |
| Evaluation | 30-task deterministic offline graph regression harness, pass@k, pass^k, HITL precision/recall/F1 and failure localization |

## Architecture

The API accepts a run request from an authenticated principal. The graph resolves a change request through MCP, obtains a separately signed A2A risk assessment, and validates the exact target and risk classification before routing. Every non-low-risk action requires a reviewer decision. Before a mutation, the orchestrator signs a short-lived permit; the MCP server independently verifies its signature and action scope inside the execution path.

```mermaid
flowchart TD
  Client[Authenticated API client] --> API[FastAPI control plane]
  API -->|thread + checkpoint| Graph[LangGraph orchestrator]
  Graph --> Intake[Structured intake / deterministic fallback]
  Intake -->|service token| MCPRead[MCP read-only lookup]
  MCPRead --> Graph
  Graph -->|fetch Agent Card| A2A[A2A risk specialist]
  A2A -->|RS256 JWS card + authenticated JSON-RPC| Graph
  Graph --> Validate[Pydantic + target binding + risk policy]
  Validate -->|low risk only| Auto[Low-risk policy route]
  Validate -->|medium / high / critical| Review[HITL interrupt + SQLite checkpoint]
  Review -->|reject| Stop[Stop without mutation]
  Review -->|approve / edit| Reassess[Re-lookup + re-assess + re-validate]
  Reassess --> Validate
  Auto --> Permit[Issue 180-second action-scoped RS256 permit]
  Review -->|approved| Permit
  Permit -->|MCP service token + permit + idempotency key| Execute[MCP mutation guard]
  Execute --> Audit[Atomic SQLite state transition + audit event]
  Graph --> Checkpoint[SQLite workflow checkpoints]
  Benchmark[Offline benchmark runner] -. mocked MCP / A2A .-> Graph
```

## Security controls and trust boundaries

**Authentication and reviewer identity.** The API requires a bearer token. A server-side map resolves the token to an identity; the request body cannot choose the reviewer. Only identities listed in the reviewer allowlist may approve, edit or reject a paused run. Use separate operator and reviewer credentials.

**Independent mutation authorization.** The MCP server does not trust a workflow status flag or a caller-supplied reviewer name. It requires its own service token and a signed RS256 permit. The MCP side checks issuer, audience, expiry, run/change/action/risk binding, idempotency key, approval method and the digest of the review comment against the current database record.

**Fail-closed risk routing.** Medium, high, critical and unknown risk values require human review or fail validation. A high risk level cannot be downgraded by the specialist's decision. An edited change ID is looked up, risk-assessed and validated again before any execution.

**A2A trust.** The orchestrator pins the configured RS256 public key, verifies issuer/audience/expiry and signed Agent Card fields, checks the configured endpoint and authenticates RPC calls. The specialist does not use a built-in signing-secret fallback.

**Persistence and replay.** MCP execution uses a SQLite transaction, a unique idempotency key and an audit row. LangGraph checkpoints are stored separately. These are local persistence controls, not highly available or tamper-proof enterprise audit storage.

## Quick start (local demonstration)

Requirements: Python 3.12+, [uv](https://docs.astral.sh/uv/), and OpenSSL.

Clone the actual repository and enter the nested Python project:

```bash
git clone https://github.com/viswa485/veritas-_Multi-agent.git
cd veritas-_Multi-agent/veritas-agent
uv sync --extra dev
```

Generate local RSA keys and separate random service/API tokens. The script refuses to overwrite an existing .env file and creates local sample data directories:

```bash
bash scripts/bootstrap-local-secrets.sh
```

The script creates private files under secrets/ and a local .env. Keep them private; the repository ignores .env, secrets/, data/ and virtual environments. Set OPENAI_API_KEY in .env only when you want the optional live LLM path. Without it, the deterministic planner fallback is used.

Run tests:

```bash
uv run pytest -v
```

### Start the three local services

Run each command in its own terminal, with the working directory set to veritas-agent. Source the same generated environment in each terminal:

```bash
set -a && source .env && set +a
uv run python services/mcp_server/server.py
```

```bash
set -a && source .env && set +a
uv run uvicorn services.a2a_specialist.server:app --host 127.0.0.1 --port 8002
```

```bash
set -a && source .env && set +a
uv run uvicorn veritas.api.main:app --host 127.0.0.1 --port 8000
```

The demo bootstrap enables seeded change requests CR-101, CR-102 and CR-103. All services are bound to loopback by default, except the MCP FastMCP server's bind host is configurable and should remain 127.0.0.1 for this local setup.

### Exercise the workflow

Load the shell credentials from .env in the terminal used for the API calls:

```bash
set -a && source .env && set +a
curl -s http://127.0.0.1:8000/health/ready
```

Start a low-risk demo run:

```bash
curl -s -X POST http://127.0.0.1:8000/runs -H "Authorization: Bearer $VERITAS_OPERATOR_TOKEN" -H "Content-Type: application/json" -d '{"user_request":"Execute CR-102 for billing scaling."}'
```

Start a high-risk run. Its response includes a run ID and an interrupt payload; use the reviewer token to resume it:

```bash
RUN_ID=$(curl -s -X POST http://127.0.0.1:8000/runs -H "Authorization: Bearer $VERITAS_OPERATOR_TOKEN" -H "Content-Type: application/json" -d '{"user_request":"Execute CR-103 on prod-db"}' | python -c 'import json,sys; print(json.load(sys.stdin)["run_id"])')
curl -s -X POST "http://127.0.0.1:8000/runs/$RUN_ID/resume" -H "Authorization: Bearer $VERITAS_REVIEWER_TOKEN" -H "Content-Type: application/json" -d '{"decision":"approve","comment":"Reviewed the demo change and rollback plan."}'
```

Get run state using the operator who created the run or an allowed reviewer:

```bash
curl -s "http://127.0.0.1:8000/runs/$RUN_ID" -H "Authorization: Bearer $VERITAS_OPERATOR_TOKEN"
```

These commands only mutate seeded local SQLite demonstration records. They do not make real infrastructure changes.

## Evaluation

Run the deterministic regression benchmark:

```bash
uv run python -m veritas.evals.runner --version local-regression --trials 3
```

The 30-task JSONL dataset covers low/high/critical risk, rejection, invalid or missing IDs, adversarial wording and ambiguity. The runner executes the LangGraph workflow with a temporary SQLite checkpointer but replaces MCP and A2A network calls with deterministic in-memory substitutes and disables the live LLM path. It reports pass@1, pass^3, HITL confusion-matrix metrics and first-failure attribution.

**Evaluation disclaimer:** this is an offline orchestration regression harness, not a live-service interoperability test, an independent security evaluation or a statistically validated agent benchmark. No raw per-trial artifacts are currently published. The old v1/v2/v3 README scores have been removed from the current performance claims because their raw run artifacts are not present in the repository.

## CI

GitHub Actions runs on Python 3.12 and 3.13. It installs the project, runs Ruff, Bandit, the test suite, the deterministic offline benchmark and an sdist/wheel build. Passing this CI validates the tested code paths and package build; it does not validate production deployment or real MCP/A2A service interoperability.

## Repository structure

```text
veritas-_Multi-agent/
├── .github/workflows/ci.yml
├── README.md
└── veritas-agent/
    ├── .env.example
    ├── scripts/bootstrap-local-secrets.sh
    ├── services/
    │   ├── mcp_server/server.py
    │   └── a2a_specialist/server.py
    ├── src/veritas/
    │   ├── api/main.py
    │   ├── graph/
    │   ├── evals/
    │   ├── config.py
    │   └── security.py
    └── tests/
```

## Production-readiness gate

The current branch improves engineering controls, but **it is not production-ready yet**. A real production deployment still requires, at minimum:

1. OIDC/SSO or an enterprise identity provider, MFA, role lifecycle/revocation and short-lived user tokens instead of a static local bearer-token map.
2. A managed secrets/KMS/HSM solution, key rotation/revocation, and a documented incident-response process.
3. TLS/mTLS, network segmentation, rate limits, request quotas, API abuse protection and secure service-to-service identity.
4. A production database with migrations, backup/restore drills, HA, retention controls and tamper-evident audit storage.
5. Real adapters with downstream idempotency guarantees and integration tests against a non-production change-management environment.
6. Independently validated risk policy, threat modelling, adversarial test coverage and human-factors review. The included risk specialist is a deterministic heuristic.
7. Observability: correlated traces, metrics, structured redacted logs, alerting, SLOs and operational runbooks.
8. Deployment hardening: container/image scanning, SBOM, pinned and reviewed dependencies, least-privilege runtime, patch process and penetration testing.

See [SECURITY.md](SECURITY.md) for the threat model and deployment checklist. Treat this project as a hardened portfolio/research prototype until those deployment-specific controls are implemented and independently validated.

## License

MIT. See [LICENSE](veritas-agent/LICENSE).
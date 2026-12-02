# VERITAS-Agent

**Verifiable, Evaluable, Resilient Inter-protocol Task Orchestration for Agentic Systems**

VERITAS-Agent is an experimental Python reference implementation for orchestrating risk-aware operational change workflows with LangGraph, Model Context Protocol (MCP), an Agent-to-Agent (A2A)-style specialist service, and human-in-the-loop (HITL) approval.

> **Project status: research / development prototype.** This repository is not production-ready and must not be connected to real infrastructure or used to authorize operational changes. The current implementation has important security, persistence, authorization, and reliability gaps documented below. The benchmark harness is a local simulation, not evidence of production performance.

## What it demonstrates

- **Stateful orchestration:** a LangGraph workflow coordinates intake, change-request lookup, risk assessment, validation, optional human review, and execution.
- **Tool boundary:** a FastMCP Streamable HTTP service exposes read and mutation tools backed by SQLite.
- **Specialist boundary:** a FastAPI service exposes a small JSON-RPC-style risk-assessment endpoint and a signed agent card. The client verifies the entire signed payload and restricts the RPC URL to the configured specialist origin.
- **Human approval pause/resume:** LangGraph `interrupt()` and `Command(resume=...)` pause high-risk workflows and resume them from a checkpoint.
- **Structured planning:** Pydantic models validate selected workflow data; optional LangChain ChatOpenAI integration is enabled with environment configuration.
- **Offline evaluation:** a local benchmark runner uses mocked MCP and specialist calls to exercise workflow paths and calculate pass@k / pass^k-style metrics.

## Architecture

```text
Client
  |
  v
FastAPI control plane (:8000)
  |
  v
LangGraph workflow + SQLite checkpoint
  |                 |
  |                 +--> HITL interrupt / resume
  |
  +--> A2A-style risk specialist (:8002)
  |      Agent card + HS256 signed token
  |
  +--> MCP tool server (:8001)
         SQLite change-request registry
         read + state mutation tools

Local evaluation runner
  +--> real LangGraph graph
  +--> mocked MCP and risk-specialist boundaries
```

The current specialist protocol is a deliberately small JSON-RPC-style implementation. Do not treat it as a complete or standards-certified A2A implementation. The agent card is signed with **HS256 (a shared-secret MAC)**; the complete signed payload is verified and its URL origin is checked, but this is not public-key JWS identity or independent service authentication.

## Repository layout

The runnable Python project is in `veritas-agent/`:

```text
veritas-agent/
├── pyproject.toml
├── services/
│   ├── mcp_server/server.py
│   └── a2a_specialist/server.py
├── src/veritas/
│   ├── api/main.py
│   ├── config.py
│   ├── graph/
│   │   ├── planner.py
│   │   ├── state.py
│   │   └── workflow.py
│   └── evals/
│       ├── datasets/benchmark.jsonl
│       ├── metrics.py
│       ├── afa_judge.py
│       └── runner.py
└── tests/
```

## Requirements

- Python **3.12 or newer**
- [uv](https://docs.astral.sh/uv/)
- An OpenAI-compatible API key is optional. Without it, intake extraction uses a deterministic local fallback.

## Quick start

Run commands from the project directory:

```bash
git clone https://github.com/viswa485/veritas-_Multi-agent.git
cd veritas-_Multi-agent/veritas-agent
uv sync --extra dev
cp .env.example .env
# Edit .env and set independent secrets (see Configuration below).
set -a; source .env; set +a
uv run pytest -q
```

Run the local simulated benchmark:

```bash
uv run python -m veritas.evals.runner --version local-prototype --trials 3
```

The benchmark uses mocked service boundaries and synthetic tasks. Results describe this harness only; do not present them as measured production reliability or compare them with external systems.

## Run the services locally

Start each service in a separate terminal, from `veritas-agent/`.

**Terminal 1 — MCP tool server**

```bash
set -a; source .env; set +a
uv run python services/mcp_server/server.py
```

**Terminal 2 — risk specialist**

```bash
set -a; source .env; set +a
uv run uvicorn services.a2a_specialist.server:app --host 127.0.0.1 --port 8002
```

**Terminal 3 — API control plane**

```bash
set -a; source .env; set +a
uv run uvicorn veritas.api.main:app --host 127.0.0.1 --port 8000
```

The current demo seeds example records `CR-101`, `CR-102`, and `CR-103` into a local SQLite database. These are synthetic demonstration records.

Example request:

```bash
curl -sS -X POST http://127.0.0.1:8000/runs \
  -H "Authorization: Bearer $VERITAS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"user_request":"Execute CR-102 for billing scaling."}'
```

For a high-risk example, submit `CR-103`. The API should return an interrupt payload; resume it using the returned run ID:

```bash
curl -sS -X POST "http://127.0.0.1:8000/runs/<RUN_ID>/resume" \
  -H "Authorization: Bearer $VERITAS_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"decision":"approve","reviewer":"demo-reviewer","comment":"Local test only"}'
```

## Configuration

Settings are read from environment variables (Pydantic Settings). The main options are:

| Variable | Purpose | Current default |
|---|---|---|
| `OPENAI_API_KEY` | Enables ChatOpenAI planner calls | Empty (offline fallback) |
| `OPENAI_BASE_URL` | OpenAI-compatible API base URL | `https://api.openai.com/v1` |
| `VERITAS_MODEL` | Chat model name | `gpt-4o-mini` |
| `MCP_SERVER_URL` | MCP endpoint | `http://127.0.0.1:8001/mcp` |
| `A2A_SPECIALIST_URL` | Specialist base URL | `http://127.0.0.1:8002` |
| `A2A_PUBLIC_URL` | Signed specialist RPC URL | `http://127.0.0.1:8002/rpc` |
| `VERITAS_API_TOKEN` | Bearer token protecting control-plane routes (minimum 32 characters) | Empty; API fails closed |
| `VERITAS_APPROVAL_SECRET` | Shared secret for short-lived, scoped MCP approval tokens (minimum 32 characters) | Empty; execution fails closed |
| `A2A_SIGNING_SECRET` | Shared HS256 signing secret for the specialist card | Empty; agent-card endpoint fails closed |
| `A2A_RPC_SECRET` | Shared HS256 secret for scoped, expiring service-to-service RPC tokens | Empty; `/rpc` fails closed |
| `CHECKPOINT_DB` | LangGraph checkpoint database | `/tmp/veritas_checkpoints.sqlite` |
| `VERITAS_MCP_HOST` | MCP bind address | `127.0.0.1` |
| `VERITAS_MCP_PORT` | MCP listen port | `8001` |
| `VERITAS_OPS_DB` | MCP SQLite registry and idempotency database | `./data/veritas_ops.sqlite` |

Set all four secrets in `.env` to independent, randomly generated values (at least 32 characters; the example uses 64 hex characters). The API, workflow, MCP mutation tool, A2A agent-card endpoint, and A2A RPC endpoint fail closed when their required secrets are missing or undersized. Inject production secrets through a secret manager, not a committed `.env` file.

## Tests and evaluation

The latest completed GitHub Actions run (run 108) passed **17 tests on Python 3.12** and **17 tests on Python 3.13**. Ruff passed on both versions (`All checks passed!`). Pytest reported one non-blocking upstream deprecation warning from Starlette using AnyIO's deprecated `BlockingPortal` alias. CI runs both checks on pull requests and pushes to `main` when project files change. The repository does not yet include a committed lockfile; CI resolves dependencies from the declared constraints.

Run the test suite:

```bash
uv run pytest -v
```

Run linting if Ruff is installed in the development extra:

```bash
uv run ruff check .
```

The evaluation runner invokes the graph while replacing the MCP and specialist network calls with in-process mocks. It is useful for deterministic workflow experiments, but it does not measure live-model quality, service availability, latency, throughput, or operational safety.

## Known limitations — release blockers

The following gaps must be addressed before any production deployment:

1. **API authentication is now token-based, not identity-based.** The control plane requires a configured bearer token and fails closed if it is missing or shorter than 32 characters. This is a single shared credential, not user identity, role-based access control, or an enterprise identity integration.
2. **MCP approval boundary is hardened with scoped tokens.** The workflow signs short-lived HS256 tokens bound to the change ID, reviewer, run ID, idempotency key, and a digest of the reviewed service/action/risk fields. MCP verifies issuer, audience, expiry, scope, bindings, and the change digest inside the transaction. Shared secret injection and rotation remain operational responsibilities; HS256 means both services share trust material.
3. **Idempotency ledger added in this branch.** The MCP service now stores idempotency keys and responses in SQLite, serializes mutations with `BEGIN IMMEDIATE`, and rejects reuse of a key for a different change. This still does not make an external side effect exactly-once if a future real executor fails between the external action and local commit.
4. **HITL edit is disabled.** Only approve/reject decisions are accepted until a safe edit flow can re-fetch the target, rerun risk assessment, and request a new approval. The workflow also re-fetches the change record immediately before mutation and rejects non-pending records.
5. **A2A trust remains symmetric.** The agent-card client verifies every signed field and checks the RPC URL origin. The `/rpc` endpoint now requires short-lived, scoped bearer tokens bound to the reviewed change. Both controls use HS256 shared-secret MACs, not asymmetric public-key identity; add managed key rotation and asymmetric trust before deployment.
6. **Persistence is demo-oriented.** The MCP registry path is now configurable and defaults to a project-local SQLite file; the specialist task store remains process memory, and the LangGraph checkpoint default remains `/tmp`. Backup, migration, retention, and multi-worker behavior are not addressed.
7. **Operational controls are incomplete.** Rate limiting, request-size limits, structured audit events, correlation IDs, graceful dependency failure handling, metrics, tracing, and deployment health/readiness checks need implementation.
8. **Evaluation scope is limited.** The benchmark uses mocked service boundaries and should not be used to claim real-world reliability or safety guarantees.

## Roadmap

- [x] Add fail-closed bearer-token authentication to the control-plane routes.
- [ ] Add identity-provider integration and role-based authorization at every externally reachable endpoint.
- [x] Require signed, scoped, expiring approval tokens at the MCP mutation boundary.
- [x] Implement a transactional SQLite idempotency ledger with unique constraints and concurrency regression tests.
- [x] Disable edited plans until a full re-assessment and re-approval flow is implemented; re-fetch the registry record before execution.
- [x] Remove the A2A hard-coded signing-secret fallback and fail closed when it is not configured.
- [ ] Add key rotation and managed trust configuration (prefer asymmetric signatures).
- [ ] Replace demo persistence with configurable durable storage, migrations, backup, and retention.
- [x] Create the configured checkpoint database parent directory automatically at API startup.
- [ ] Add security tests, API contract tests, concurrency tests, and failure-injection tests.
- [x] Add pull-request CI for Python 3.12 and 3.13, the test suite, and Ruff lint checks.
- [x] Configure weekly Dependabot updates for Python dependencies and GitHub Actions.
- [ ] Add automated vulnerability scanning and a committed dependency lockfile.
- [x] Add short-lived, change-scoped bearer authentication to the A2A RPC endpoint.
- [ ] Add authentication/authorization to MCP read/resource surfaces and add observability, rate limiting, health/readiness checks, and deployment documentation.
- [ ] Validate protocol compatibility against the relevant MCP and A2A specifications.

## Responsible use

Use only synthetic records and isolated local environments. Never connect this prototype to production accounts, cloud control planes, databases, identity systems, or other real infrastructure. Human approval in the demo is a workflow example, not a substitute for an independently enforced authorization control.

## License

No license file is currently included in the repository. Unless and until a license is added, all rights remain reserved by the copyright holder.

# VERITAS-Agent

**Verifiable, Evaluable, Resilient Inter-protocol Task Orchestration for Agentic Systems**

VERITAS-Agent is an experimental Python reference implementation for orchestrating risk-aware operational change workflows with LangGraph, Model Context Protocol (MCP), an Agent-to-Agent (A2A)-style specialist service, and human-in-the-loop (HITL) approval.

> **Project status: research / development prototype.** This repository is not production-ready and must not be connected to real infrastructure or used to authorize operational changes. The current implementation has important security, persistence, authorization, and reliability gaps documented below. The benchmark harness is a local simulation, not evidence of production performance.

## What it demonstrates

- **Stateful orchestration:** a LangGraph workflow coordinates intake, change-request lookup, risk assessment, validation, optional human review, and execution.
- **Tool boundary:** a FastMCP Streamable HTTP service exposes read and mutation tools backed by SQLite.
- **Specialist boundary:** a FastAPI service exposes a small JSON-RPC-style risk-assessment endpoint and an agent-card endpoint.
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

The current specialist protocol is a deliberately small JSON-RPC-style implementation. Do not treat it as a complete or standards-certified A2A implementation. The agent card is signed with **HS256 (a shared-secret MAC)**; this is not public-key JWS identity or independent service authentication.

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
uv run python services/mcp_server/server.py
```

**Terminal 2 — risk specialist**

```bash
uv run uvicorn services.a2a_specialist.server:app --host 127.0.0.1 --port 8002
```

**Terminal 3 — API control plane**

```bash
uv run uvicorn veritas.api.main:app --host 127.0.0.1 --port 8000
```

The current demo seeds example records `CR-101`, `CR-102`, and `CR-103` into a local SQLite database. These are synthetic demonstration records.

Example request:

```bash
curl -sS -X POST http://127.0.0.1:8000/runs \
  -H "Content-Type: application/json" \
  -d '{"user_request":"Execute CR-102 for billing scaling."}'
```

For a high-risk example, submit `CR-103`. The API should return an interrupt payload; resume it using the returned run ID:

```bash
curl -sS -X POST "http://127.0.0.1:8000/runs/<RUN_ID>/resume" \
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
| `MCP_SERVER_URL` | MCP endpoint | `http://localhost:8001/mcp` |
| `A2A_SPECIALIST_URL` | Specialist base URL | `http://localhost:8002` |
| `A2A_SIGNING_SECRET` | Shared HS256 signing secret | **Insecure development fallback** |
| `CHECKPOINT_DB` | LangGraph checkpoint database | `/tmp/veritas_checkpoints.sqlite` |

Do not use the development signing-secret fallback outside local experiments. Configure secrets through a secret manager or protected environment injection. The current code does not yet enforce a secure secret at startup.

## Tests and evaluation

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

1. **No API authentication or authorization.** The control-plane endpoints and MCP mutation tool are not protected by an identity/access-control layer.
2. **Approval is not independently enforced at the tool boundary.** The MCP mutation endpoint trusts caller-supplied reviewer data; a caller can bypass the intended workflow unless the tool service verifies an approval authorization itself.
3. **Idempotency is incomplete.** The MCP service accepts an idempotency key but does not persist or validate it. The current status check is not a complete idempotency ledger and is not sufficient for concurrent requests.
4. **HITL edit path needs hardening.** Edited change IDs are not re-fetched and revalidated against the risk assessment and authorization context before execution.
5. **Development secrets are unsafe.** The specialist has a hard-coded fallback signing secret. HS256 also relies on both services sharing the same secret.
6. **Persistence is demo-oriented.** Services use fixed `/tmp` database paths, and the specialist task store is process memory. Backup, migration, retention, and multi-worker behavior are not addressed.
7. **Operational controls are incomplete.** Rate limiting, request-size limits, structured audit events, correlation IDs, graceful dependency failure handling, metrics, tracing, and deployment health/readiness checks need implementation.
8. **Evaluation scope is limited.** The benchmark uses mocked service boundaries and should not be used to claim real-world reliability or safety guarantees.

## Roadmap

- [ ] Enforce authentication and role-based authorization at every externally reachable endpoint.
- [ ] Require signed, scoped, expiring approval tokens at the MCP mutation boundary.
- [ ] Implement a transactional idempotency ledger with unique constraints and concurrency tests.
- [ ] Re-fetch and revalidate all edited plans before approval and execution.
- [ ] Remove insecure secret defaults; support key rotation and explicit trust configuration.
- [ ] Replace demo persistence with configurable durable storage, migrations, backup, and retention.
- [ ] Add security tests, API contract tests, concurrency tests, and failure-injection tests.
- [ ] Add CI for formatting, static checks, dependency/security scanning, and test execution.
- [ ] Add observability, rate limiting, health/readiness checks, and deployment documentation.
- [ ] Validate protocol compatibility against the relevant MCP and A2A specifications.

## Responsible use

Use only synthetic records and isolated local environments. Never connect this prototype to production accounts, cloud control planes, databases, identity systems, or other real infrastructure. Human approval in the demo is a workflow example, not a substitute for an independently enforced authorization control.

## License

No license file is currently included in the repository. Unless and until a license is added, all rights remain reserved by the copyright holder.

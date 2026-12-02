# VERITAS-Agent

**Verifiable, Evaluable, Resilient Inter-protocol Task Orchestration for Agentic Systems**

VERITAS-Agent is a Python reference implementation for orchestrating risk-aware operational change requests. It combines LangGraph workflow orchestration, a FastAPI control plane, MCP tools, an A2A-style risk specialist, SQLite persistence, and human-in-the-loop (HITL) review.

[![CI](https://github.com/viswa485/veritas-_Multi-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/viswa485/veritas-_Multi-agent/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue)
![Status](https://img.shields.io/badge/status-research%20prototype-orange)

> [!WARNING]
> **Research / development prototype — not production-ready.** Use synthetic change records in an isolated local environment only. Do not connect VERITAS to production infrastructure or use its demo approval process to authorize real operational changes.

## 1. Understand the system

### Architecture

\`\`\`mermaid
flowchart TB
    Client["User / API Client"] -->|"Bearer token"| API["FastAPI control plane :8000"]
    API --> Graph["LangGraph workflow"]

    subgraph Specialist["Risk specialist service"]
      Card["Signed agent card"]
      RPC["Authenticated JSON-RPC-style endpoint :8002"]
      Card --> RPC
    end

    subgraph Tools["MCP tool service"]
      MCP["FastMCP :8001"]
      Registry[("SQLite change registry")]
      Ledger[("SQLite idempotency ledger")]
      MCP --> Registry
      MCP --> Ledger
    end

    Graph <-->|"Signed card + short-lived scoped RPC token"| RPC
    Graph <-->|"Lookup / execute + approval token"| MCP
    Graph --> Checkpoint[("SQLite graph checkpoint")]
    Graph --> Review{"HITL review"}
    Review -->|"Approve"| Graph
    Review -->|"Reject"| End["Rejected"]
\`\`\`

### Request and approval lifecycle

\`\`\`mermaid
sequenceDiagram
    autonumber
    actor User
    participant API as FastAPI
    participant Graph as LangGraph
    participant MCP as MCP service
    participant Risk as Risk specialist
    actor Reviewer

    User->>API: POST /runs + bearer token
    API->>Graph: Start workflow
    Graph->>MCP: query_change_request
    MCP-->>Graph: Current record
    Graph->>Risk: Verify signed card and request assessment
    Risk-->>Graph: Risk score + rationale
    Graph->>Graph: Apply local risk policy
    alt High / critical risk
        Graph-->>API: Checkpoint interrupt
        API-->>Reviewer: Review details
        Reviewer->>API: approve or reject
        API->>Graph: Resume checkpoint
    else Lower-risk policy path
        Graph->>Graph: Continue under local policy
    end
    Graph->>MCP: Execute with scoped approval + idempotency key
    MCP->>MCP: Verify token, fingerprint, status and replay
    MCP-->>Graph: Execution result
    Graph-->>API: Final workflow state
    API-->>User: Result
\`\`\`

### Approval decision path

\`\`\`mermaid
flowchart TD
    Start["Change record retrieved"] --> Assess["Specialist risk assessment"]
    Assess --> Floor["Apply local high / critical risk floor"]
    Floor --> High{"Human approval required?"}
    High -->|"Yes"| Pause["Pause and persist checkpoint"]
    Pause --> Decision{"Reviewer decision"}
    Decision -->|"Reject"| Rejected["Finish as rejected"]
    Decision -->|"Approve"| Refresh["Re-fetch current change record"]
    High -->|"No"| Refresh
    Refresh --> Pending{"Still pending and unchanged?"}
    Pending -->|"No"| Fail["Fail safely"]
    Pending -->|"Yes"| Sign["Create scoped approval token"]
    Sign --> Execute["MCP validates token + idempotency"]
    Execute --> Done["Return execution result"]
\`\`\`

The specialist service is a deliberately small JSON-RPC-style implementation. It is **not** a complete or standards-certified A2A implementation.

## 2. Main capabilities

| Capability | Implementation |
|---|---|
| Workflow orchestration | LangGraph state graph and SQLite checkpoint |
| API control plane | FastAPI with fail-closed bearer token |
| Tool integration | FastMCP Streamable HTTP service |
| Risk specialist | FastAPI endpoint with signed agent card and authenticated RPC |
| Human review | LangGraph interrupt/resume; approve or reject |
| Approval authorization | Short-lived HS256 token scoped to run, reviewer and change |
| Change integrity | Fingerprint of change ID, service, action and declared risk |
| Duplicate execution protection | SQLite idempotency ledger and serialized transaction |
| Validation | Pydantic models and local high/critical risk floor |
| Quality checks | pytest and Ruff in GitHub Actions |

### Security boundaries in plain language

- The API requires a configured bearer token. This is currently a **shared credential**, not per-user identity or role-based access control.
- The MCP mutation tool independently verifies a short-lived approval token. It checks issuer, audience, expiry, scope, reviewer, run, idempotency key and the approved change fingerprint.
- The A2A-style specialist card is signed. The client verifies the entire signed payload and checks that its RPC URL matches the configured specialist origin.
- The A2A RPC endpoint requires a separate short-lived bearer token scoped to risk assessment and bound to the change fingerprint.
- High and critical registry risk cannot be downgraded by the specialist response.
- HITL editing is disabled. A changed plan must be submitted as a new run and assessed again.

**Cryptography note:** HS256 is a shared-secret MAC. It is not asymmetric public-key identity. Secrets must be independent, protected and rotated operationally.

## 3. Quick start

### Requirements

- Python **3.12 or 3.13**
- [uv](https://docs.astral.sh/uv/)
- An OpenAI-compatible API key is optional. The intake planner has a deterministic local fallback.

### Install

Run from the repository root:

\`\`\`bash
git clone https://github.com/viswa485/veritas-_Multi-agent.git
cd veritas-_Multi-agent/veritas-agent

uv sync --extra dev
cp .env.example .env
\`\`\`

### Configure secrets

Open \`.env\` and replace all four secret placeholders with **different random values**. Generate each value separately:

\`\`\`bash
openssl rand -hex 32
\`\`\`

The four secrets are:

| Variable | Used by |
|---|---|
| \`VERITAS_API_TOKEN\` | Protects API control-plane routes |
| \`VERITAS_APPROVAL_SECRET\` | Signs MCP execution approvals |
| \`A2A_SIGNING_SECRET\` | Signs the risk specialist agent card |
| \`A2A_RPC_SECRET\` | Authenticates requests to the risk specialist RPC endpoint |

Do not reuse one secret for multiple purposes. Do not commit \`.env\`. For deployed environments, inject secrets from a secret manager.

### Run automated checks

\`\`\`bash
uv run pytest -q
uv run ruff check .
\`\`\`

The latest completed CI matrix passed **20 tests on Python 3.12** and **20 tests on Python 3.13**. Ruff passed on both versions. One non-blocking upstream deprecation warning remains from Starlette's test client using AnyIO's deprecated \`BlockingPortal\` alias.

## 4. Start the services locally

Start each service in a separate terminal. In every terminal, first enter the project directory and load environment variables:

\`\`\`bash
cd veritas-agent
set -a
source .env
set +a
\`\`\`

**Terminal 1 — MCP tool service**

\`\`\`bash
uv run python services/mcp_server/server.py
\`\`\`

**Terminal 2 — Risk specialist**

\`\`\`bash
uv run uvicorn services.a2a_specialist.server:app --host 127.0.0.1 --port 8002
\`\`\`

**Terminal 3 — API control plane**

\`\`\`bash
uv run uvicorn veritas.api.main:app --host 127.0.0.1 --port 8000
\`\`\`

The services bind to loopback for local use. Do not expose them directly to the internet.

## 5. Try the demo API

The MCP service seeds synthetic example records such as \`CR-101\`, \`CR-102\` and \`CR-103\` into its local SQLite database.

### Submit a lower-risk example

\`\`\`bash
curl -sS -X POST http://127.0.0.1:8000/runs \\
  -H "Authorization: Bearer $VERITAS_API_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"user_request":"Execute CR-102 for billing scaling."}'
\`\`\`

### Submit a high-risk example

\`\`\`bash
curl -sS -X POST http://127.0.0.1:8000/runs \\
  -H "Authorization: Bearer $VERITAS_API_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"user_request":"Execute CR-103 for database maintenance."}'
\`\`\`

A high-risk request should pause for human review and return a run identifier / interrupt payload. Resume that run with an explicit decision:

\`\`\`bash
curl -sS -X POST "http://127.0.0.1:8000/runs/<RUN_ID>/resume" \\
  -H "Authorization: Bearer $VERITAS_API_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"decision":"approve","reviewer":"demo-reviewer","comment":"Local test only"}'
\`\`\`

Use \`"decision":"reject"\` to reject the request. The workflow accepts only approve/reject; editing is intentionally disabled.

## 6. Configuration reference

Settings are loaded from environment variables. Main variables:

| Variable | Purpose | Default |
|---|---|---|
| \`OPENAI_API_KEY\` | Optional model API key | Empty |
| \`OPENAI_BASE_URL\` | OpenAI-compatible API endpoint | \`https://api.openai.com/v1\` |
| \`VERITAS_MODEL\` | Chat model | \`gpt-4o-mini\` |
| \`VERITAS_API_TOKEN\` | API bearer credential | Empty; API fails closed |
| \`VERITAS_APPROVAL_SECRET\` | MCP approval signing secret | Empty; execution fails closed |
| \`MCP_SERVER_URL\` | MCP Streamable HTTP endpoint | \`http://127.0.0.1:8001/mcp\` |
| \`VERITAS_MCP_HOST\` | MCP bind host | \`127.0.0.1\` |
| \`VERITAS_MCP_PORT\` | MCP listen port | \`8001\` |
| \`VERITAS_OPS_DB\` | Registry and idempotency database | \`./data/veritas_ops.sqlite\` |
| \`A2A_SPECIALIST_URL\` | Specialist base URL | \`http://127.0.0.1:8002\` |
| \`A2A_PUBLIC_URL\` | Signed specialist RPC URL | \`http://127.0.0.1:8002/rpc\` |
| \`A2A_SIGNING_SECRET\` | Agent-card signature secret | Empty; card endpoint fails closed |
| \`A2A_RPC_SECRET\` | Specialist RPC bearer-token secret | Empty; RPC fails closed |
| \`CHECKPOINT_DB\` | LangGraph checkpoint database | \`/tmp/veritas_checkpoints.sqlite\` |

The application requires secrets to be at least 32 characters. The example uses 64 hexadecimal characters.

## 7. Tests and evaluation

Run tests and lint locally:

\`\`\`bash
uv run pytest -v
uv run ruff check .
\`\`\`

GitHub Actions runs both commands on Python 3.12 and 3.13 for pull requests and pushes to \`main\`.

The local evaluation runner is:

\`\`\`bash
uv run python -m veritas.evals.runner --version local-prototype --trials 3
\`\`\`

It runs the real LangGraph graph but replaces the MCP and specialist network calls with in-process mocks and synthetic tasks. It is useful for deterministic workflow experiments; it does **not** measure live-model quality, production reliability, service availability, latency, throughput or operational safety.

## 8. Repository layout

\`\`\`text
veritas-_Multi-agent/
├── .github/
│   ├── workflows/ci.yml
│   └── dependabot.yml
├── README.md
└── veritas-agent/
    ├── pyproject.toml
    ├── .env.example
    ├── services/
    │   ├── mcp_server/server.py
    │   └── a2a_specialist/server.py
    ├── src/veritas/
    │   ├── api/
    │   ├── graph/
    │   ├── evals/
    │   └── config.py
    └── tests/
\`\`\`

## 9. Known limitations and production roadmap

This project has meaningful prototype security controls, but it is **not production-ready**. Before any real deployment, address:

- [ ] Replace the shared API bearer token with per-user identity, RBAC and auditable reviewer identity.
- [ ] Add authentication/authorization to MCP read/resource surfaces and any externally reachable MCP endpoint.
- [ ] Add managed key rotation and asymmetric service identity.
- [ ] Move A2A task storage out of process memory and define retention.
- [ ] Add database migrations, backup, restore and retention procedures.
- [ ] Add rate limiting, request-size limits, structured audit events, correlation IDs, metrics, tracing and health/readiness endpoints.
- [ ] Add automated vulnerability scanning and commit a dependency lockfile.
- [ ] Add protocol conformance tests for MCP and the intended A2A specification.
- [ ] Complete deployment, secrets, network and incident-response documentation.

Other implementation limitations:

- The MCP idempotency ledger protects the local SQLite mutation boundary. It cannot guarantee exactly-once behavior for a future external side effect if the external operation succeeds but the local transaction fails.
- The A2A task store remains in-memory and is not durable across process restarts.
- The default LangGraph checkpoint path is local SQLite; backup, multi-worker and operational retention strategies are not included.
- The evaluation harness is simulated and must not be used to claim real-world reliability or safety guarantees.

## 10. UI status

There is no browser dashboard in this repository. VERITAS is currently a backend/API orchestration prototype. The diagrams in this README describe the implementation rather than pretending a web interface exists. A human-review and operations dashboard would be a separate frontend project.

## License

No license file is currently included. Unless and until a license is added, all rights remain reserved by the copyright holder.

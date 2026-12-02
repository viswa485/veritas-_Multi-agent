# VERITAS-Agent

**Verifiable, Evaluable, Resilient Inter-protocol Task Orchestration for Agentic Systems**

A Python reference project for coordinating operational change requests with **LangGraph**, **FastAPI**, **MCP tools**, an **A2A-style risk specialist**, and **human approval gates**.

[![CI](https://github.com/viswa485/veritas-_Multi-agent/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/viswa485/veritas-_Multi-agent/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)
![Status](https://img.shields.io/badge/status-research%20prototype-orange)

> [!WARNING]
> **Research / development prototype — not production-ready.** Run it only with synthetic records in an isolated environment. Do not connect it to real infrastructure or use its demo workflow to authorize operational changes.

## What does it do?

A user submits a change request such as \`Execute CR-103\`. VERITAS looks up the record, assesses its risk, applies local safety rules, pauses for human approval when required, and sends a signed, idempotent execution request to the MCP tool service.

## Architecture

\`\`\`mermaid
flowchart LR
    U["User / Client"] -->|"Bearer token"| API["FastAPI control plane"]
    API --> G["LangGraph orchestrator"]

    subgraph Services["Service boundaries"]
      MCP["MCP tool server"]
      A2A["A2A-style risk specialist"]
    end

    G <-->|"Lookup / execute"| MCP
    G <-->|"Signed card + scoped RPC token"| A2A
    G --> HITL{"Human approval?"}
    HITL -->|"Approve"| G
    HITL -->|"Reject"| END["Rejected"]
    MCP --> DB[("SQLite registry + idempotency ledger")]
    G --> CP[("SQLite graph checkpoint")]
\`\`\`

## How a run works

\`\`\`mermaid
sequenceDiagram
    autonumber
    actor User
    participant API as FastAPI
    participant Graph as LangGraph
    participant MCP as MCP Server
    participant Risk as Risk Specialist
    actor Reviewer

    User->>API: POST /runs (authenticated)
    API->>Graph: Start run
    Graph->>MCP: Look up change request
    MCP-->>Graph: Current change record
    Graph->>Risk: Verify signed card, request risk assessment
    Risk-->>Graph: Risk score and rationale
    Graph->>Graph: Apply local high/critical risk floor
    alt Human approval required
        Graph-->>API: Pause with review payload
        API-->>Reviewer: Present approve / reject decision
        Reviewer->>API: Submit decision
        API->>Graph: Resume checkpoint
    else Low-risk policy path
        Graph->>Graph: Continue under local policy
    end
    Graph->>MCP: Execute with scoped approval token + idempotency key
    MCP->>MCP: Verify token, change fingerprint and current status
    MCP-->>Graph: Execution result
    Graph-->>API: Final run state
    API-->>User: Result
\`\`\`

## Security controls in this prototype

| Control | What it does |
|---|---|
| API bearer token | Protects control-plane routes; currently one shared credential |
| Scoped approval token | Authorizes a specific change, run, reviewer and execution scope |
| Change fingerprint | Rejects execution if the approved service/action/risk fields changed |
| SQLite idempotency ledger | Serializes duplicate mutations and returns stored results |
| A2A card verification | Verifies the complete signed card and checks the configured RPC origin |
| A2A RPC token | Requires a short-lived token scoped to the requested risk assessment |
| Local risk floor | Prevents a specialist response from downgrading registry-declared high/critical risk |
| HITL gate | Supports approve/reject; editing is disabled until safe re-assessment is implemented |

These are prototype-level controls, not a production security certification. HS256 uses shared secrets; the current API token is not per-user identity or RBAC.

## Quick start

**Requirements:** Python 3.12 or 3.13 and [uv](https://docs.astral.sh/uv/).

\`\`\`bash
git clone https://github.com/viswa485/veritas-_Multi-agent.git
cd veritas-_Multi-agent/veritas-agent

uv sync --extra dev
cp .env.example .env
\`\`\`

Open \`.env\` and replace all four secret placeholders with different random values. Generate a value for each secret with:

\`\`\`bash
openssl rand -hex 32
\`\`\`

Load the configuration in each terminal before starting a service:

\`\`\`bash
set -a
source .env
set +a
\`\`\`

Run the checks:

\`\`\`bash
uv run pytest -q
uv run ruff check .
\`\`\`

For service startup commands, API examples, configuration details and troubleshooting, see the **[full setup guide](veritas-agent/README.md)**.

## Repository map

| Path | Purpose |
|---|---|
| \`veritas-agent/src/veritas/api/\` | Authenticated FastAPI control plane |
| \`veritas-agent/src/veritas/graph/\` | LangGraph workflow, planning, HITL and execution |
| \`veritas-agent/services/mcp_server/\` | MCP tools, SQLite registry and idempotency |
| \`veritas-agent/services/a2a_specialist/\` | Signed specialist card and scoped RPC endpoint |
| \`veritas-agent/tests/\` | API, workflow, security and concurrency tests |
| \`.github/workflows/ci.yml\` | Python 3.12 / 3.13 test and Ruff matrix |
| \`.github/dependabot.yml\` | Weekly dependency update configuration |

## Verification

The latest completed CI matrix passed **20 tests on Python 3.12** and **20 tests on Python 3.13**. Ruff passed on both versions. One non-blocking upstream Starlette/AnyIO deprecation warning remains in the test client.

The evaluation runner uses mocked service boundaries and synthetic tasks. Its metrics are not live production reliability or safety measurements.

## What is not production-ready yet?

Before any real deployment, the project still needs per-user identity and RBAC, authentication for MCP read/resource surfaces, managed key lifecycle and asymmetric service identity, durable A2A task storage, database migrations/backups, rate limiting, structured audit and telemetry, health/readiness endpoints, automated vulnerability scanning, a committed dependency lockfile, protocol conformance tests, and deployment hardening.

## Is there a web UI?

**Not currently.** VERITAS is a backend/API and agent-orchestration prototype. The diagrams above describe its real workflow; there is no dashboard or browser interface to screenshot. A monitoring/approval dashboard would be a separate frontend project.

## License

No license file is included. All rights remain reserved by the copyright holder unless a license is added.

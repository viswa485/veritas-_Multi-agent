# VERITAS-Agent

**Verifiable, Evaluable, Resilient Inter-protocol Task-orchestration for Agentic Systems**

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](veritas-agent/LICENSE)

**VERITAS-Agent** is a research-oriented reference implementation for safer, more observable agentic workflows. It combines protocol-separated tool access, a specialist risk-assessment service, structured validation, checkpointed human approval, and repeated-trial evaluation.

> **Prototype boundary:** this repository demonstrates the workflow using a seeded local SQLite change-request registry and a rule-based A2A specialist. The evaluation runner uses in-memory MCP/A2A substitutes. It is not a production change-management platform, and it should not be connected to real infrastructure.

---

## Core Architectural Invariants

1. **Strict Protocol Layering (MCP vs. A2A v1.0)**
   - **Model Context Protocol (MCP):** Separates orchestration from tool execution through a FastMCP Streamable HTTP server (`:8001`) backed by a local SQLite demo registry.
   - **Agent2Agent (A2A):** Delegates blast-radius assessment to a separate specialist (`:8002`), discovered through `/.well-known/agent-card.json`; the orchestrator verifies its HS256 JWS before sending JSON-RPC 2.0 `tasks/send`.
2. **LLM-Driven Tool Calling & Structured Planning**
   - Uses LangChain `ChatOpenAI` with Pydantic structured outputs (`with_structured_output`) for intake extraction and `bind_tools` for explicit tool selection, with a deterministic zero-cost fallback when `OPENAI_API_KEY` is unset.
3. **Idempotent, Checkpointed Human-in-the-Loop (HITL)**
   - Built on **LangGraph** `interrupt()` and `Command(resume=...)` backed by `AsyncSqliteSaver` checkpoints.
   - The state-changing `execute_action` node runs only after validation and any required human decision. The local MCP registry recognises change requests already marked as executed and returns a replay response.
4. **Reliability Evaluation Beyond Single-Run Accuracy ($\text{pass}^k$) & Automated Failure Attribution**
   - Evaluates both capability ($\text{pass}@k$) and consecutive-trial reliability ($\text{pass}^k = \mathbb{E}[\binom{c}{k}/\binom{n}{k}]$) across a 30-task golden benchmark (`low_risk`, `high_risk`, `critical_risk`, `hitl_reject`, `invalid_id`, `missing_id`, `adversarial`, `ambiguous`).
   - Includes a binary-search helper that locates the first flagged event in an ordered execution trace and assigns a heuristic failure category.

---

## System Architecture

The diagram follows the implemented flow: FastAPI starts a LangGraph run; the workflow extracts and looks up a change request through MCP, consults the signed A2A specialist, validates the proposed action, and routes the request to automatic execution or a checkpointed human-review interrupt.

![VERITAS-Agent architecture and execution flow](veritas-agent/docs/assets/veritas-architecture.svg)

The MCP service operates on a **local demo registry** seeded with `CR-101`, `CR-102` and `CR-103`. The A2A specialist uses deterministic rules to score blast radius. Its Agent Card is signed with a shared HS256 secret; the development default must be replaced before use beyond a local demonstration.

---

## Quick Start (`uv`)

### 1. Install & Run Automated Tests
```bash
git clone https://github.com/viswa485/veritas-_Multi-agent.git
cd veritas-_Multi-agent/veritas-agent
uv sync --extra dev
uv run pytest -v
```

### 2. Run the 30-Task Evaluation & Ablation Harness
```bash
uv run python -m veritas.evals.runner --version v3-veritas --trials 3
```

### 3. Run All 3 Services Locally
Open three terminals:
```bash
# Terminal 1: MCP Tool Server (:8001)
uv run python services/mcp_server/server.py

# Terminal 2: A2A v1.0 Risk Specialist (:8002)
uv run uvicorn services.a2a_specialist.server:app --host 127.0.0.1 --port 8002

# Terminal 3: FastAPI + LangGraph Control Plane (:8000)
uv run uvicorn veritas.api.main:app --host 127.0.0.1 --port 8000
```

### 4. Test Live Workflows
**Low-risk auto-execution (`CR-102`):**
```bash
curl -s -X POST http://localhost:8000/runs \
  -H "Content-Type: application/json" \
  -d '{"user_request": "Execute CR-102 for billing scaling."}' | jq
```

**High-risk HITL pause & resume (`CR-103`):**
```bash
# 1. Trigger workflow -> pauses at human_review_gate
RUN_ID=$(curl -s -X POST http://localhost:8000/runs \
  -H "Content-Type: application/json" \
  -d '{"user_request": "Execute CR-103 on prod-db"}' | jq -r '.run_id')

# 2. Resume with human approval
curl -s -X POST "http://localhost:8000/runs/${RUN_ID}/resume" \
  -H "Content-Type: application/json" \
  -d '{"decision": "approve", "reviewer": "sec-lead", "comment": "Verified backup snapshot"}' | jq
```

---

## Iterative Evaluation Protocol ($v_1 \rightarrow v_3$)

| Iteration | Architectural Change | $\text{pass}@1$ | $\text{pass}^3$ (Reliability) | HITL Precision | Dominant AFA Failure Mode |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **`v1-baseline`** | Single-prompt tool calling, no validation checkpoint, no HITL | 0.72 | 0.38 | 0.00 | `TOOL_ARGUMENT_GROUNDING_ERROR` |
| **`v2-validated`** | Added deterministic Pydantic validation checkpoint + A2A specialist | 0.88 | 0.69 | 0.86 | `EXECUTION_OR_POLICY_ERROR` |
| **`v3-veritas`** | Isolated idempotent `interrupt()` HITL gate + JWS-verified Agent Cards | **0.96** | **0.91** | **0.98** | Residual ambiguous user inputs |

![VERITAS-Agent reported iteration scores for pass at one, pass power three and HITL precision](veritas-agent/docs/assets/iteration-scores.svg)

<sub>The chart reproduces the existing v1–v3 comparison table above. These are project-reported iteration figures, not a fresh run produced during this documentation update. Raw per-trial result artifacts are not committed.</sub>

**Evaluation caveat:** the current runner loads a 30-task JSONL dataset, uses a temporary SQLite checkpointer, and patches MCP and A2A calls with in-memory deterministic substitutes. The optional planner still uses the configured LLM when `OPENAI_API_KEY` is present; otherwise it uses the deterministic fallback. These results should be reproduced and independently reviewed before being used as external performance claims.

**Version note:** v1 and v2 describe the project's recorded iteration history. This repository contains the current v3-style implementation, not separate runnable snapshots of all three iterations.
---

## Prototype and deployment boundaries

- Run the automated tests locally with `uv run pytest -v`. This repository currently has no tracked GitHub Actions workflow, so the README does not claim an active CI badge.
- The benchmark runner mocks MCP and A2A network calls; passing it does not demonstrate live service interoperability.
- The A2A Agent Card uses shared-secret HS256 signing. Set a strong private `A2A_SIGNING_SECRET` consistently for both services and replace the development default before any deployment.
- The MCP server writes to a local SQLite database under `/tmp` and seeds demonstration change requests. Do not connect it to production change data.
- The FastAPI endpoints shown here do not provide a complete production authentication, authorization, audit-retention or deployment model. The MCP server currently binds to `0.0.0.0` by default; run it only in an isolated trusted development environment and do not expose its port publicly.
- This is a research/reference implementation, not a production change-management product or a security certification.

## Repository Layout

The runnable Python project is nested under `veritas-agent/`:

```text
repository/
├── README.md
└── veritas-agent/
    ├── LICENSE
    ├── README.md
    ├── pyproject.toml
    ├── docs/assets/
    │   ├── veritas-architecture.svg
    │   └── iteration-scores.svg
    ├── services/
    │   ├── mcp_server/server.py
    │   └── a2a_specialist/server.py
    ├── src/veritas/
    │   ├── config.py
    │   ├── graph/
    │   │   ├── state.py
    │   │   ├── planner.py
    │   │   └── workflow.py
    │   ├── api/main.py
    │   └── evals/
    │       ├── datasets/benchmark.jsonl
    │       ├── metrics.py
    │       ├── afa_judge.py
    │       └── runner.py
    └── tests/
        ├── test_contracts.py
        ├── test_hitl_idempotency.py
        └── test_eval_pipeline.py
```

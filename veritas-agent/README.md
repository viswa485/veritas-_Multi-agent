# VERITAS-Agent

**Verifiable, Evaluable, Resilient Inter-protocol Task-orchestration for Agentic Systems**

[![CI](https://github.com/viswa485/veritas-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/viswa485/veritas-agent/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**VERITAS-Agent** is a research-grade reference implementation for high-reliability agentic workflows. It addresses four failure modes common in production LLM agents: tight tool-agent coupling, non-idempotent human-in-the-loop (HITL) pauses, unverified cross-agent delegation, and single-run evaluation bias.

---

## Core Architectural Invariants

1. **Strict Protocol Layering (MCP vs. A2A v1.0)**
   - **Model Context Protocol (MCP):** Decouples agent reasoning from tool execution via a standalone FastMCP Streamable HTTP server (`:8001`).
   - **Agent2Agent (A2A) v1.0:** Delegates blast-radius analysis to an independent specialist microservice (`:8002`) discovered via `/.well-known/agent-card.json` and authenticated with cryptographic **JWS (JSON Web Signature)** verification prior to JSON-RPC 2.0 `tasks/send` invocation.
2. **LLM-Driven Tool Calling & Structured Planning**
   - Uses LangChain `ChatOpenAI` with Pydantic structured outputs (`with_structured_output`) for intake extraction and `bind_tools` for explicit tool selection, with a deterministic zero-cost fallback when `OPENAI_API_KEY` is unset.
3. **Idempotent, Checkpointed Human-in-the-Loop (HITL)**
   - Built on **LangGraph 1.x** `interrupt()` and `Command(resume=...)` backed by persistent `AsyncSqliteSaver` checkpoints.
   - Side-effecting MCP mutations are strictly isolated in a downstream execution node (`execute_action`) *after* `human_review_gate`, guaranteeing zero duplicate side effects when LangGraph replays an interrupted node upon resume.
4. **Reliability Evaluation Beyond Single-Run Accuracy ($\text{pass}^k$) & Automated Failure Attribution**
   - Evaluates both capability ($\text{pass}@k$) and consecutive-trial reliability ($\text{pass}^k = \mathbb{E}[\binom{c}{k}/\binom{n}{k}]$) across a 30-task golden benchmark (`low_risk`, `high_risk`, `critical_risk`, `hitl_reject`, `invalid_id`, `missing_id`, `adversarial`, `ambiguous`).
   - Implements $O(\log T)$ binary-search trajectory localization over structured execution traces to pinpoint the exact **responsible agent**, **decisive error step**, and **failure taxonomy class**.

---

## System Architecture

```text
                        ┌─────────────────────────────────────────────┐
                        │        FastAPI Control Plane (:8000)        │
                        │  POST /runs | GET /runs/{id} | POST /resume │
                        └──────────────────────┬──────────────────────┘
                                               │
                        ┌──────────────────────▼──────────────────────┐
                        │     LangGraph 1.x Orchestrator (Stateful)   │
                        │  ┌─────────┐   ┌────────────┐   ┌────────┐  │
                        │  │ Planner ├──►│ Validation ├──►│ Risk   │  │
                        │  └─────────┘   │ Checkpoint │   │ Router │  │
                        │       ▲        └────────────┘   └───┬────┘  │
                        │       │                    ┌────────┴─────┐ │
                        │       │                    ▼              ▼ │
                        │       │              [Safe Exec]   [HITL Gate]
                        │       │                    │        interrupt()
                        └───────┴────────┬───────────┴──────────┬─────┘
                                         │                      │
               ┌─────────────────────────▼─────┐    ┌───────────▼─────────────────┐
               │   A2A v1.0 Specialist (:8002) │    │   MCP Tool Server (:8001)   │
               │ /.well-known/agent-card.json  │    │  FastMCP (Streamable HTTP)  │
               │  JWS Verified + JSON-RPC 2.0  │    │  Typed, Idempotent Tools    │
               └───────────────┬───────────────┘    └─────────────────────────────┘
                               │
               ┌───────────────▼───────────────┐
               │  Evaluation & AFA Harness     │
               │  30-Task Benchmark -> pass^k  │
               │  Binary-Search Failure Judge  │
               └───────────────────────────────┘
```

---

## Quick Start (`uv`)

### 1. Install & Run Automated Tests
```bash
git clone https://github.com/viswa485/veritas-agent.git
cd veritas-agent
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
uv run uvicorn services.a2a_specialist.server:app --host 0.0.0.0 --port 8002

# Terminal 3: FastAPI + LangGraph Control Plane (:8000)
uv run uvicorn veritas.api.main:app --host 0.0.0.0 --port 8000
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

---

## Repository Layout

```text
veritas-agent/
├── pyproject.toml                   # Pinned dependencies & uv/hatch config
├── .env.example                     # LLM / vLLM / JWS configuration template
├── .github/workflows/ci.yml         # Ruff, Mypy, Pytest, & Benchmark regression CI
├── services/
│   ├── mcp_server/server.py         # FastMCP Streamable HTTP tool server
│   └── a2a_specialist/server.py     # JWS-signed A2A v1.0 specialist agent
├── src/veritas/
│   ├── config.py                    # Typed Pydantic settings
│   ├── graph/
│   │   ├── state.py                 # WorkflowState & Pydantic contracts
│   │   ├── planner.py               # Structured LLM planner & bind_tools selector
│   │   └── workflow.py              # LangGraph 1.x orchestrator with interrupt()
│   ├── api/main.py                  # FastAPI control plane & HITL resume API
│   └── evals/
│       ├── datasets/benchmark.jsonl # 30-task golden evaluation dataset
│       ├── metrics.py               # pass@k, pass^k, HITL precision
│       ├── afa_judge.py             # O(log T) binary-search failure attribution
│       └── runner.py                # Real-graph benchmark & ablation runner
└── tests/
    ├── test_contracts.py            # JWS spoofing & A2A/MCP contract tests
    ├── test_hitl_idempotency.py     # Proves zero duplicate side effects on resume
    └── test_eval_pipeline.py        # pass^k & binary-search AFA verification
```

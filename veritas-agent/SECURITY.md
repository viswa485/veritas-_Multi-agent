# Security model and production-readiness checklist

## Security posture

VERITAS-Agent is a **security-hardened local research prototype**, not a production change-management service. The implementation demonstrates multiple trust boundaries and enforcement points, but the local SQLite registry, static bearer-token authentication and deterministic risk specialist are not suitable for real infrastructure execution.

Do not connect this repository to production change systems, privileged cloud APIs, real databases or live infrastructure.

## Assets to protect

- Integrity of change-request records and state-changing operations.
- Authenticity and authorization of reviewer decisions.
- Integrity of the A2A specialist identity and risk-assessment response.
- Confidentiality of API bearer tokens, service tokens and RSA private keys.
- Integrity and availability of LangGraph checkpoints and MCP/A2A SQLite state.
- Traceability of who approved a demo mutation, why it was approved and which action was executed.

## Trust boundaries

| Boundary | Control in this prototype | Important limitation |
|---|---|---|
| Client → FastAPI | Bearer token resolved to a configured identity; reviewer allowlist for decisions | Static token map, no OIDC/SSO, MFA, revocation or user lifecycle |
| FastAPI → LangGraph | Server-created run ID and persisted checkpoint thread | Local SQLite only; no multi-instance coordination |
| Orchestrator → MCP | Separate service token on every tool call | Shared static service token, not mTLS or workload identity |
| Orchestrator → A2A | Pinned RS256 public key, issuer/audience/expiry validation and configured endpoint comparison | Static key pinning; no discovery trust federation or automated rotation |
| A2A → orchestrator | Authenticated JSON-RPC endpoint and signed Agent Card | Specialist risk analysis is deterministic heuristic logic, not independently validated |
| Orchestrator → mutation permit | Short-lived RS256 permit scoped to run, change, action, risk and reviewer-comment digest | Signing key files/environment are still deployment-managed secrets |
| MCP → SQLite | Independent permit verification, transaction, unique idempotency key and execution-event row | Local DB is not HA, tamper-proof, centrally retained or backed up automatically |

## Implemented safeguards

### Identity and authorization
- API routes require a bearer token.
- The API maps the token to a server-configured identity; a request cannot self-assert the reviewer name.
- Only identities in the configured reviewer allowlist can resume a run with a human decision.
- API input models reject unexpected fields and apply request/comment length limits.

### Risk and approval
- The workflow fails closed on unknown risk classifications.
- All non-low-risk changes require human approval; a high risk record cannot be downgraded by a specialist response.
- An edited change ID is looked up, risk-assessed and validated again before execution.
- The MCP mutation independently validates the actual stored change/action/risk against a signed permit.

### Signed execution permit
- RS256 permit includes issuer, audience, identity, approval method, change ID, action, risk level, run ID, a unique token ID, issue/not-before/expiry times and a digest of the review comment.
- Permit lifetime is short (180 seconds by default).
- Automatic policy permits can only be issued for low-risk records.
- MCP verifies the permit signature and scope before changing database state.
- The MCP execution-event table uses unique idempotency keys and permit IDs to constrain replay.

### Protocol trust
- The A2A Agent Card is RS256-signed and expires after five minutes.
- The orchestrator pins the public key and verifies the signer identity, audience, expiry, signed fields and configured endpoint.
- A2A RPC requires a service bearer token.
- MCP tool calls require a separate service token.

### Local secrets
- Run `bash scripts/bootstrap-local-secrets.sh` from the `veritas-agent/` directory to create distinct A2A and approval RSA key pairs and random API/service tokens.
- The bootstrap script sets restrictive file permissions and refuses to overwrite an existing `.env`.
- Never commit `.env`, the `secrets/` directory, private keys or database files.
- For any non-local deployment, use a managed secrets system and a controlled key-rotation process instead of repository-local files.

## Known limitations and residual risks

1. **Authentication is not enterprise identity.** The configured bearer-token map has no OIDC, SSO, MFA, revocation, short-lived JWT sessions, group synchronization or audit trail for identity lifecycle.
2. **No production transport security deployment is included.** The example is bound to loopback. A remote deployment requires TLS/mTLS, network policies, firewall rules, service identity and certificate lifecycle management.
3. **Risk assessment is heuristic.** The A2A service uses transparent string/risk-level rules. It is not a calibrated model, formal risk engine or independent safety authority.
4. **No real infrastructure adapter is included.** MCP changes a seeded local SQLite row. The project does not execute actual cloud, database, network or deployment operations.
5. **SQLite is local persistence.** There is no HA topology, tested backup/restore, migration framework, distributed locking, multi-region support or cross-service transaction.
6. **Audit is not tamper-proof.** Execution rows are stored locally, without WORM storage, signing of the log, external timestamping, central retention or independently administered audit access.
7. **No automated key rotation or revocation.** Key-file replacement and service restart must be operationally coordinated; old permits are time-limited, but there is no revocation service or key ID rotation protocol.
8. **No rate limiting or abuse controls.** Production deployment requires per-principal quotas, request throttling, concurrency limits, payload limits at the reverse proxy and abuse monitoring.
9. **Observability is incomplete.** Add distributed tracing, correlation IDs across API/LangGraph/MCP/A2A, metrics, redacted structured logs, alerting, SLOs and operational runbooks.
10. **Evaluation is offline.** The benchmark runner mocks MCP/A2A calls and forces the deterministic planner fallback. It does not validate network protocol interoperability, live LLM behavior or human-subject outcomes.
11. **No production security validation has been performed.** There is no external penetration test, independent threat-model review, formal verification or compliance assessment.

## Production deployment gate

Do not mark this project production-ready or connect it to real change-management systems until all applicable items below are complete and evidenced:

- [ ] Replace the local token map with an OIDC/OAuth2 identity provider; enforce MFA for privileged reviewers and maintain revocation/role lifecycle.
- [ ] Define least-privilege roles for operators, reviewers, service identities and administrators.
- [ ] Use a managed secrets service or HSM/KMS; protect and rotate A2A and approval signing keys; publish key IDs and define rollover/revocation.
- [ ] Enforce TLS/mTLS end-to-end, network segmentation, ingress/egress allowlists and private service networking.
- [ ] Replace the demonstration SQLite registry with an approved production adapter that supports transactional/idempotent operations and independent authorization.
- [ ] Use production-grade database deployment, schema migrations, encryption at rest, backup/restore testing, HA and disaster-recovery objectives.
- [ ] Move approval/execution events to centrally controlled, append-only/tamper-evident audit storage with retention and access reviews.
- [ ] Validate risk policy with domain experts, representative scenarios, adversarial tests and documented false-negative analysis.
- [ ] Add rate limiting, DoS protections, queue/concurrency controls, timeouts, retries with bounded backoff and circuit breakers.
- [ ] Add telemetry, secret-safe logging, traces, metrics, alerts, SLOs and operator runbooks.
- [ ] Add live MCP/A2A contract tests against a staging environment, including authentication failures, key rotation, replay, timeout and partial-failure scenarios.
- [ ] Run dependency/container scanning, SBOM generation, image signing, deployment hardening and independent penetration testing.
- [ ] Complete a documented privacy, data-retention and human-approval governance review.
- [ ] Obtain an independent security review and record the evidence for release approval.

## Incident response notes

If any local token or private key is exposed:
1. Stop the affected services and do not reuse the credential.
2. Replace the exposed API/service token or signing key in the managed secret store.
3. Reissue the corresponding public key/trust configuration and restart affected services.
4. Review the MCP execution-event table and application logs for unexpected actions.
5. Preserve evidence and follow the organisation's incident reporting process.

The bootstrap script is intended for local development only. It does not automate rotation, revocation or incident response.

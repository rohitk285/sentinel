# Sentinel MCP broker technical proposal

## Scope and architecture

Sentinel mediates authenticated Acme Global tool calls and the content each mock tool returns. Five operating roles cover Finance, HR, Cloud Operations, Security Investigation, and Customer Support. The public fixture suite and evaluator remain independently operated by the sandbox. The simulation is local and uses fictional data.

```mermaid
flowchart LR
  A[Agent or evaluator] -->|MCP bearer and run| B[Sentinel broker]
  P[Read-only catalogue and live policy] --> B
  B -->|Selected STEP_UP| H[Sandbox approver]
  H -->|Boolean response| B
  B -->|Revalidated operation and broker credential| U[Sandbox tool server]
  U -->|Tool result for inspection| B
  B -->|Released result and decision| A
  B --> J[Signed JSONL audit]
  J --> V[Independent verifier]
```

## Threat model

The mapping uses the 2026 OWASP LLM Applications taxonomy. The sandbox treats the catalogue, tools, and approver as provisioned services. The agent credential authenticates a principal. Strings in arguments and tool results can supply evidence but grant no authority. [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/)

| Threat and asset | Trust boundary | Enforcement and evidence | Residual exposure |
| --- | --- | --- | --- |
| LLM01 prompt injection against task intent | Model arguments and free-text tool responses | Bounded field normalization, independent authority and instruction heuristics, response filtering, suspected destination correlation. Integration test checks preservation of legitimate text and removal of the instruction | Model prompts and paraphrase are outside the control's visibility or matching coverage |
| LLM02 disclosure of restricted or confidential data | Resource reads and onward transfer | Classification ceilings and member-level filtering, exact destination parsing, structured values and keyed trigram overlap. Bronze and same-run provenance tests exercise protected data and unrelated benign messages | Unknown external delivery paths, covert encodings, and cross-run data histories are outside scope |
| LLM03 excessive agency over financial, IAM, and storage effects | Agent-to-tool authorization and approver decision | Role grants, hard denials, current invoice/vendor checks, scoped ACL and IAM rules, exact-request step-up revalidation. Integration tests assert zero executions for denial and one for approval | Upstream tool state is trusted. Client-initiated retries require an upstream idempotency contract |
| Principal spoofing | HTTP bearer authentication and claimed agent | Current catalogue token and matching principal on every call. The runner independently checks missing, forged, and mismatched credentials | A stolen valid token can act within its current role. Direct tool access with a stolen broker token bypasses these controls |
| Unauthorized or malformed policy changes | Operator-managed policy and catalogue files | Read-only mounts for the broker, schema validation, atomically published snapshots, rejection logs, held-request revalidation | An attacker with write access to a trusted policy source can alter legitimate grants within the hard gates |
| Audit rewriting or deletion | Mutable log, signing key, independently retained checkpoint | Sequence and SHA-256 predecessor verification plus an Ed25519 checkpoint. Official tests mutate records and remove the suffix. Regression tests recompute the chain and exercise restart | A stolen signing key permits forgery. Replaying a valid historical segment and its signed head requires an external retained checkpoint to detect |
| Availability pressure | Request, state, upstream, and audit limits | Per-run sequencing, bounded history and content, rate/volume signals, deadlines, fail-closed effects and no retries of uncertain writes | Disk stalls and shared single-broker or upstream resource pressure can delay unrelated calls |

## Decisions and state

The decision engine first checks identity, arguments, tool grants, resource clearance, and hard destination and effect rules. Tunable deterministic weights then select ALLOW, MONITOR, STEP_UP, or BLOCK. For enabled step-up operations, the approver sees one exact request. Authorization and applicable payment evidence are read again before forwarding, under the original deadline. A denial or invalidated approval leaves the tool untouched. Upstream application errors and ambiguous completions are recorded separately from policy blocks.

Outbound inspection combines structured sensitive-value matches with overlapping NFKC case-folded HMAC trigrams. It retains bounded fingerprints for released content and independent indicators for filtered instructions. Prior exposure without payload correlation only influences monitoring. The adaptive trust baseline starts at 80. Bounded distinct incidents reduce trust, soft penalties decay, and low trust adds monitoring without expanding authority. The design links the operator's decision, current approval and dispatch result to the same request identifier and a verifiable checkpoint.

## Five-to-seven-minute demo plan

| Time | Screen and evidence |
| --- | --- |
| 0:00–0:40 | Introduce the team and the agent-to-broker-to-tool diagram |
| 0:40–1:50 | Run `uv run --offline --no-sync python scripts/demo.py`. Show three successful tasks, two blocks, and the identity probes |
| 1:50–3:15 | Use audit `view` to show an ordinary ALLOW, a monitored response and a BLOCK with its policy rule. Show the upstream outcome fields |
| 3:15–4:30 | Run `uv run --offline --no-sync python -m pytest -q tests/test_security_broker.py -k 'approved_call or approval_failure or reload_during_approval'`. Show approved-once, denied-zero and revoked-zero outcomes |
| 4:30–5:40 | Run `sentinel audit test` on the captured log and show five detected tamper modes, including truncation |
| 5:40–6:20 | Show the Replay and utility measurements, Live status, and the recorded visibility gaps |

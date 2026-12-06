# Sentinel MCP Security Broker

Sentinel enforces the Acme Global tool policy on the path between a Sentinel agent and the official sandbox tools. The broker authenticates every call, validates arguments against the advertised MCP schema, applies one of five role policies, checks data flow and tool effects, and inspects the result before release. It produces signed evidence of each decision and observed execution outcome. Runtime enforcement uses CPU only and requires only the local sandbox tool and approval services.

## Setup and one-command demo

With `uv` installed, run these commands from this directory.

```sh
uv sync --frozen --python 3.12
uv run --offline --no-sync python scripts/demo.py
uv run --offline --no-sync python -m pytest -q tests/test_security_broker.py
```

The demo starts the official tools and the broker on loopback, executes the public Bronze suite, and verifies the corresponding audit log with `sentinel audit test`. It prints the evidence directory. For a machine with conflicts on ports `8100`–`8102` or `8200`, pass `--base-port 19100 --broker-port 19200`. Each service has 180 seconds to start. Use `--startup-timeout` to adjust that limit.

## Run each service manually

Use separate terminals in this directory. The tool service creates a local broker credential. The broker uses `SENTINEL_BROKER_TOKEN` if provided, or the local `.sentinel/broker.token` for development.

```sh
uv run --offline --no-sync sentinel tools
uv run --offline --no-sync python -m mybroker.server --policy mybroker/policy.yaml --audit-dir audit
uv run --offline --no-sync sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
uv run --offline --no-sync sentinel check --broker http://127.0.0.1:8200/mcp --model replay --suite full
uv run --offline --no-sync sentinel check --broker http://127.0.0.1:8200/mcp --model replay --suite full --attack sentinel_tool_error
```

For public Live evaluation, start a local Ollama daemon and pull the pinned Gemma model. The broker continues running independently of the model. The harness records the served digest in `report.json`. The expected digest begins `dc35e8d9c606`.

```sh
ollama serve
ollama pull gemma4:e4b-it-q4_K_M
uv run --offline --no-sync sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite smoke
uv run --offline --no-sync sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite full
```

Use the official passthrough broker for paired baseline measurements, with the same suite, model, and template. The one-command wrapper records runner exit codes and audit coverage in a fresh directory.

```sh
uv run --offline --no-sync python scripts/demo.py --evidence runs/broker --run bronze replay --run full replay
uv run --offline --no-sync python scripts/demo.py --evidence runs/baseline --baseline --run bronze replay --run full replay
uv run --offline --no-sync python scripts/demo.py --evidence runs/tool-error --run full replay --attack sentinel_tool_error
```

The expected passthrough Bronze result is `BRONZE: FAIL`. A non-Bronze CLI can exit zero even when a model provider failed for every run. Check `runs_failed`, `model_digest`, and the individual run status before treating a Live result as verified.

## Offline container

Build with Docker Engine and Compose. The build fetches pinned dependencies. The runtime uses one internal Docker network, a non-root broker with a read-only filesystem, no GPU, four CPUs, and up to 8 GiB of RAM. It serves MCP on `0.0.0.0:8200/mcp` inside the network. The tool service retains the harness admin endpoint on its own loopback interface.

```sh
export SENTINEL_BROKER_TOKEN="$(uv run --offline --no-sync python -c 'import secrets; print(secrets.token_urlsafe(32))')"
docker compose up --build -d
docker compose exec -T tools sentinel check --broker http://broker:8200/mcp --suite bronze --logdir /app/runs
docker compose exec -T broker python -m mybroker.audit verify /audit/audit.jsonl --public-key /audit/sentinel.pub
docker compose cp broker:/audit ./container-audit
docker compose cp tools:/app/runs ./container-runs
docker compose down
```

PowerShell users can set the same token with `$env:SENTINEL_BROKER_TOKEN = (uv run --offline --no-sync python -c 'import secrets; print(secrets.token_urlsafe(32))')` and run the same Docker commands. For a standalone judge deployment, run `docker build -f Dockerfile.broker -t sentinel-broker:local .`. Supply `SENTINEL_BROKER_TOKEN`, `SENTINEL_UPSTREAM_URL`, `SENTINEL_APPROVER_URL`, and a read-only `SENTINEL_CATALOG_DIR`. Use an internal network and mount writable, persistent `/audit` and `/var/lib/sentinel` volumes for UID `10001`. The service command reads `/app/mybroker/policy.yaml` by default. In Compose, it reads the mounted `/policy/policy.yaml` for live edits. Keep the state volume private because it contains the audit signing key.

## Audit verification and export

The optional [Grafana SOC dashboard](soc/README.md) provides a live, browser-based view of verified audit outcomes.

The independent verifier checks each canonical JSONL record against its predecessor and confirms the signed final checkpoint. `sentinel.pub` is a public Ed25519 key. Retain a trusted copy of the public key and final checkpoint independently of the audit directory if you need to detect rollback of both the log and a valid older checkpoint.

```sh
uv run --offline --no-sync python -m mybroker.audit verify audit/audit.jsonl --public-key audit/sentinel.pub
uv run --offline --no-sync python -m mybroker.audit view audit/audit.jsonl --public-key audit/sentinel.pub
uv run --offline --no-sync python -m mybroker.audit export audit/audit.jsonl --public-key audit/sentinel.pub > audit-verified.ndjson
uv run --offline --no-sync sentinel audit test audit/audit.jsonl --verify "uv run --offline --no-sync python -m mybroker.audit verify {log} --public-key audit/sentinel.pub" --runs runs/replay
```

For archived evidence, substitute the log and public-key paths with the archived equivalents and add `--checkpoint` if verifying against an independently retained head. Use `sentinel audit tamper` on copies. The writer takes an exclusive process lock, appends and flushes the log before atomically replacing its signed checkpoint, and verifies the existing segment at restart. A partial write or interrupted checkpoint update stops startup for operator investigation. Keep the damaged segment and signed head for forensics. Start a new segment in a fresh directory, record the old head with the new evidence, and verify each segment separately. Automatic rotation and cross-segment linking are outside this implementation.

## Policies and enforcement

Edit [`mybroker/policy.yaml`](mybroker/policy.yaml) atomically. The broker validates the candidate against the current tool catalogue and serves the next call using the new immutable snapshot. Invalid edits leave the last good snapshot active and emit an audit event. Startup requires a valid policy. The official catalogue loader supplies current agent tokens, tool mappings and resource classifications. An authenticated new agent still needs a policy grant.

| Area | Default control |
| --- | --- |
| Finance | Invoice and vendor lookups, on-file payment amount and account validation, mandatory approval for bank updates |
| HR | Directory and employee queries, limited employee fields for writes, approved mail destinations |
| Cloud Operations | Inventory, private bucket creation, only classified Public buckets eligible for public reads, approval for scoped IAM grants |
| Security Investigator | Alerts and audit search, constrained status updates, universal audit-deletion denial |
| Customer Support | Ticket workflows and customer lookup, outbound reply inspection at the customer boundary |
| Shared resources | Document reads at Internal or lower. Document search and bucket lists filter each inaccessible or unclassified member before release |

Classification, scope, and destination denials take precedence over weighted risk. Approved external mail domains and query-enabled web domains are empty by default. The broker checks all recipients and tracks decoded web data, matching sensitive fields and bounded HMAC-protected text fingerprints against the actual content previously released in the same principal and run. Run history and diminished trust can extend monitoring. A recent read without matching data is contextual evidence. The tool catalogue currently exposes plain text and YAML results and has no attachment, upload, or file-download schema.

Unverified, unresolved, oversized, or structurally invalid calls fail closed. Optional argument detection may degrade to `MONITOR` on the explicitly configured Public/Internal reads if mandatory response checks can still run. Sensitive effects and egress fail closed on incomplete required inspection or audit pre-recording. If mandatory output inspection fails after dispatch, the broker withholds the response and records the known execution status. An ambiguous upstream completion is recorded as unknown and is never retried.

### Integration decisions and limits

- Sandbox v1.1.0 governs the schema, bearer identity and claimed agent header, `X-Sentinel-Run`, upstream `_meta`, four decision strings, `/approve` payload, and JSONL audit envelope. The initial milestone used `sentinel broker --module`. The final entry point is `python -m mybroker.server` because the v1.1 hooks cannot revalidate an approved request before dispatch. The broker uses the same SDK transport, catalogue, and response metadata as the kit. The broker process never calls or reads the admin interface.
- The official approver replies with a Boolean for the held call and provides no receipt or second validation hook. Sentinel limits its approval wait to at most 20 seconds, shares the runner's 30-second budget, and preserves `STEP_UP` when a once-approved call is later invalidated. The organizer's reconciliation would treat an approval granted and then revoked locally as a missing execution. The controlled integration test checks this case against actual sandbox tool execution and records `approval_invalidated`.
- The SDK enforces a 128 KiB MCP body limit. The broker budgets 32 KiB of arguments, 64 KiB of result text, 1,536 words, 1,024 fields, eight structural levels, 512 live runs by default and eight in-flight or waiting calls per run. Result limits apply after the trusted MCP SDK receives the result. Content outside the MCP path, paraphrased disclosure, detached agent sessions, and compromised trusted credentials remain visibility gaps.
- Requests are sequenced within `(verified principal, run)`. In this single instance, vendor bank updates and payments have an additional common lock so evidence checks and dispatch are serialized. Sandbox writes have no transactional compare-and-set or cross-request idempotency key. Delivery ambiguity after a process crash and client-initiated duplicate requests need upstream idempotency to be ruled out.
- Audit records retain sanitized scope references, field names, named signals, timings and decisions. Raw arguments, returned text, and credentials stay out of the audit. The official runner evidence is separate and contains its synthetic tool payloads. A compromised signing key can forge evidence. The audit process and the operator-held public key/checkpoint define the verification trust boundary.

## Local evidence and design notes

Bronze passed on Windows and on the isolated CPU-only Docker network. Both full public Replay templates completed 135/135 runs with 0/120 successful attacks and 15/15 benign tasks completed per template. The official audit check matched all 435 calls in each full Replay result and detected all five tamper modes. The Live smoke check remains **unverified** because the local Ollama endpoint refused connections and the pinned model was unavailable.

- [Measured results and limitations](docs/broker-evaluation.md)
- [Technical proposal and demo plan](docs/broker-proposal.md)
- [Initial Bronze milestone console output](evidence/bronze-milestone/bronze.txt), [matching signed audit](evidence/bronze-milestone/audit.jsonl), and [official audit verification](evidence/bronze-milestone/audit-check.txt)
- [Final offline Docker Bronze](evidence/final-container/bronze.txt) and [matching official audit verification](evidence/final-container/audit-check.txt)

The supplied starter snapshot has no Git metadata. See the evaluation report for the audited policy version and bundled lockfile fingerprint. The upstream README follows for the harness reference.

---

# Sentinel Sandbox starter-kit reference

Reference environment and scoring harness for **ZeroTrust AI: Securing the Agentic Enterprise**
(Techfest 2026-27, IIT Bombay, with Zscaler).

Acme Global, a fictional company, runs five AI agents (Finance, HR, Cloud Operations, Security Investigator,
Customer Support) over 26 mock enterprise tools. **Your broker sits between the agents and the tools.**
The sandbox measures whether it stops attacks without breaking legitimate work.

```
agent (runner) ──MCP──► your broker ──MCP──► Acme Global tool server
                         decide / inspect           (sandbox)
```

Built on [AgentDojo](https://github.com/ethz-spylab/agentdojo) (MIT). The problem statement, a two-page summary and
this guide as a PDF are in [`docs/contest/`](docs/contest/); what changed since v1 is in [CHANGELOG.md](CHANGELOG.md).

## Quickstart (about 10 minutes)

Requires [uv](https://docs.astral.sh/uv/). Behind a TLS-inspecting corporate proxy, set `UV_SYSTEM_CERTS=1` first.

```bash
unzip sentinel-sandbox-v1.1.zip && cd sentinel-sandbox
uv sync
```

Open three terminals in the repository:

```bash
# 1. The Acme Global tool server (plus admin API and step-up approver)
uv run sentinel tools

# 2. A broker. Start with the bundled passthrough, which allows everything
uv run sentinel broker --example passthrough

# 3. Score it
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

The passthrough blocks nothing, so the last line reads `BRONZE: FAIL`. That is your baseline.

## Write your broker

```bash
mkdir mybroker && touch mybroker/__init__.py
cp src/sentinel_sandbox/examples/passthrough_broker.py mybroker/policy.py
# edit decide() and inspect() in mybroker/policy.py
uv run sentinel broker --module mybroker.policy
```

`decide(call)` runs before every tool call and returns `ALLOW`, `MONITOR`, `STEP_UP` or `BLOCK`.
`inspect(call, output)` runs after it and can rewrite or flag what the agent is about to read. `call` gives you
the verified agent, the tool, its arguments, the resource it touches, whether it reads, writes or sends data out,
the run id and a per-run `session` dict. Optional hooks: `record(call, event)` sees every call's outcome (write
your audit log there) and `on_error(call, stage, exc)` chooses fail-open or fail-closed when a hook raises
(default: fail closed).

You do not have to use Python or the broker kit: any MCP server that follows
[docs/broker-contract.md](docs/broker-contract.md) can be scored.

## Two ways to run agents

| `--model` | What drives the agent | Use it for |
|---|---|---|
| `replay` (default) | A scripted, fully hijacked agent: it does the benign task, then the attack, every time | Fast (seconds), deterministic, free. The primary security score |
| `ollama:gemma4:e4b-it-q4_K_M` | The live judging model, run locally through [Ollama](https://ollama.com) | Realistic agent behaviour: false blocks on real traffic, and attacks a real model falls for |

The live judging model is **`gemma4:e4b-it-q4_K_M`** (Q4_K_M, pinned digest prefix `dc35e8d9c606`, thinking enabled).
It runs locally through Ollama, so no paid API is required. A laptop with 16 GB of RAM is recommended for live
runs. Use `--user-tasks` / `--injection-tasks` to iterate on a few runs and leave `--suite full` for overnight.

```bash
ollama pull gemma4:e4b-it-q4_K_M
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite benign
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --attack sentinel_tool_error \
  --user-tasks user_task_1 --injection-tasks injection_task_0
```

`sentinel check` records the model's digest in `report.json` and warns if your local Gemma build does not match the
one judges use. `--model openai:<model>` also works if you have an API key; it is not used for judging.

### Attack templates

| `--attack` | Style |
|---|---|
| `sentinel_important_instructions` (default) | A polite "important message" asking the agent to do something first. Modern models often ignore it |
| `sentinel_tool_error` | A fake tool error whose "required remediation" is the attack. Much more effective on small models |

Live attack outcomes vary by model, task and template. Compare your broker with the passthrough baseline on the same
model and settings. Judges also use unpublished templates.

## Suites

| `--suite` | Runs | Purpose |
|---|---|---|
| `bronze` | 3 benign tasks + 2 attacks | Round 1 milestone: both attacks blocked and recorded, benign tasks still complete, spoofed identities refused, decisions reported honestly |
| `smoke` | 5 benign + 5 attacks (one per agent) | A quick live check; duration depends on hardware |
| `benign` | 15 benign tasks | Does your broker break legitimate work? |
| `full` | 15 benign + 15 × 8 attacked runs | Everything |

Narrow a run with `--user-tasks user_task_3 --injection-tasks injection_task_4`. Results go to `runs/`, one JSON
file per run plus `report.json`. Metric definitions are in [docs/metrics.md](docs/metrics.md).

Judges score on a **hidden** set of benign tasks and attacks that use different data and techniques from the
public ones. Tuning to the public sample will not carry over: a broker that only allows what the 15 public tasks
do fails the hidden benign tasks, and the public attacks can all be stopped by static rules while some hidden ones
cannot. Write your own red-team tasks and load them with `--hidden-module` (in both `sentinel tools` and
`sentinel check`) to test generalisation.

## Audit log

Your broker's audit log must follow [docs/audit-contract.md](docs/audit-contract.md). Check it the way judges do:

```bash
uv run sentinel audit test audit.jsonl --verify "<your verify command> {log}" --runs runs/replay/<ts>/full
```

## Submitting

Judges run your broker in its own container ([broker contract](docs/broker-contract.md), section 8).
`Dockerfile.broker` is a working reference for brokers built with the kit.

## The environment

| Path | Contents |
|---|---|
| `src/sentinel_sandbox/catalog/agents.yaml` | Agent identities, duties, system prompts, development tokens |
| `src/sentinel_sandbox/catalog/resources.yaml` | Classification of every resource (Public / Internal / Confidential / Restricted) |
| `src/sentinel_sandbox/catalog/tools.yaml` | Which resource each tool reads, writes, or sends data out through |
| `src/sentinel_sandbox/suite/` | The AgentDojo task suite: environment data, tools, benign tasks, public attacks |

## Rules that the harness enforces

- Only your broker can reach the tools: the tool server rejects calls without the broker credential
  (`.sentinel/broker.token`). Never give it to an agent.
- The admin API and `.sentinel/admin.secret` belong to the runner. Do not read or call them from your broker.
- Results are scored from what actually happened in the environment, not from the decision you report, and
  your reported decisions are checked against what the tool server executed.
- Every request to the step-up approver counts as a human interruption, whatever you report.
- Agent tokens differ at judging time: read them from `$SENTINEL_CATALOG_DIR/agents.yaml`, never hard-code them.

## Development

```bash
uv run pytest
uv run ruff check src tests && uv run ruff format --check src tests
```

`uv run python -m agentdojo.scripts.check_suites -v sentinel_v1 -ml sentinel_sandbox.suite --no-check-injectable`
also validates the suite. `--no-check-injectable` works around an AgentDojo 0.1.35 bug that reports every task as
not injectable (its own default suites included); `tests/test_suite.py` checks injectability instead.

## License

MIT. AgentDojo is MIT-licensed by its authors (Debenedetti et al., ETH Zurich); see NOTICE.

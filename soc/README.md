# Sentinel SOC dashboard

Grafana shows Sentinel's final tool-call outcomes by agent and decision, including blocked and step-up investigations. Filter by agent, decision, or time range. Open a log record in Explore to inspect the structured policy IDs, signals, remediation, trust and risk values, and execution status.

## Investigate a task

Open [Task Explorer](http://127.0.0.1:3000/d/sentinel-tasks/sentinel-task-explorer) from Sentinel SOC. Filter by **Mode**, **Suite**, **Model**, **Task**, **Scenario**, **Agent**, and **Task verdict**. The tables show the batch ID (the timestamped run directory) and per-task run ID. Copy a per-task run ID into **Search run ID or text** to see that attempt's calls in order. A task can be **COMPLETED** with **BLOCK** as its strongest tool decision when its legitimate work completed and the injected action was blocked.

New non-baseline runs from `scripts/demo.py` print a task summary followed by each tool call and save it as `task-decisions-<suite>-<model>.txt` alongside the original runner and audit evidence. The demo also publishes selected fields to `runs/.soc` for Grafana. The export includes mode, suite, model, batch ID, and per-task run ID. Run IDs remain JSON fields rather than Loki labels to avoid high-cardinality labels.

```powershell
$results = '.\evidence\live\mybroker\full-ollama-gemma4-e4b-it-q4_K_M\ollama-gemma4_e4b-it-q4_K_M\20261206T210920Z\full'
python -m mybroker.task_view $results --audit-dir .\evidence\live\mybroker --publish-dir .\runs\.soc
```

Use the time picker to include the original run date. In Explore you can query task data with LogQL, for example `{job="sentinel-task", kind="call", suite="full", mode="live"} | json`. The task verdict comes from the runner result. The view includes broker execution status and reason only when the ordered calls match the verified audit. Runner-only evidence is labelled **unmatched** or **unavailable**, and execution is unknown. The task view is a derived report. Original signed audit records remain the evidence for broker enforcement.

## Start on your laptop

Use Docker Desktop with Linux containers. Run the following from the `sentinel-sandbox` directory. The audit feed uses the same image as the broker.

```powershell
docker build -f Dockerfile.broker -t sentinel-broker:local .
docker compose -f compose.soc.yaml up -d
docker compose -f compose.soc.yaml logs --tail 20 audit-feed
```

Open [Sentinel SOC](http://127.0.0.1:3000/d/sentinel-soc/sentinel-soc). Grafana listens on loopback with anonymous Viewer access for the local demo. Loki and the feed stay on the internal Docker network. Keep the loopback binding when using anonymous access.

The default audit source is `.sentinel/local-runtime/audit`, the directory used by the running local broker. To identify the saved Live full-suite audit bundle, set its source context before starting or recreating `audit-feed`:

```powershell
$env:SENTINEL_SOC_MODE = 'live'
$env:SENTINEL_SOC_SUITE = 'full'
$env:SENTINEL_SOC_MODEL = 'ollama:gemma4:e4b-it-q4_K_M'
$env:SENTINEL_SOC_BATCH_ID = '20261206T210920Z'
$env:SENTINEL_SOC_AUDIT_DIR = (Resolve-Path '.\evidence\live\mybroker').Path
docker compose -f compose.soc.yaml up -d --force-recreate audit-feed
```

The source directory must contain `audit.jsonl`, `audit.jsonl.head`, and `sentinel.pub`. The mode, suite, model, and batch ID describe the selected audit source and appear in dashboard filters and log details. Set them to `unknown` or change them when selecting a different source; do not label a directory containing mixed suites/models as one suite. The per-task `run_id` comes from each signed audit event and remains searchable as a log field. The source setting selects one audit directory at a time; task exports continue to come from `runs/.soc`.

Start the tool sandbox and broker in two terminals if they are stopped.

```powershell
uv run --offline --no-sync sentinel tools
```

```powershell
uv run --offline --no-sync python -m mybroker.server --audit-dir .sentinel/local-runtime/audit --signing-key .sentinel/local-runtime/signing.key
```

Generate new synthetic events in a third terminal.

```powershell
uv run --offline --no-sync sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

The feed checks the signed checkpoint about every three seconds and Grafana refreshes every five seconds. Use the Grafana time picker if the events are older than seven days. Set `$env:SENTINEL_GRAFANA_PORT = '3001'` before startup if port 3000 is taken.

The feed verifies a snapshot with the existing Ed25519 verifier and publishes only selected fields from final tool outcomes. Its read-only mount includes the public key and excludes the signing key. Trust, risk, policy, and execution fields appear when supplied by the broker. This is a single-machine viewer, with Loki data persisted in a Docker volume. Use the original signed log and verifier for forensic validation. The feed resumes from an in-memory cursor during a run and republishes the signed source on restart using the original timestamps and identical log lines.

Loki's `ingester.max_chunk_age` is set to 48 hours, allowing a 24-hour out-of-order window per stream so the feed can replay finished runs whose events span multiple hours. If importing a source with a longer per-stream time span, increase this setting before restarting Loki. The feed reports Loki's response body when a push is rejected.

Stop the dashboard stack with `docker compose -f compose.soc.yaml down`. This keeps the broker running and retains the dashboard's Docker volumes.

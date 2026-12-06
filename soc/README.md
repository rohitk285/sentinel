# Sentinel SOC dashboard

Grafana shows Sentinel's final tool-call outcomes by agent and decision, including blocked and step-up investigations. Filter by agent, decision, or time range. Open a log record in Explore to inspect the structured policy IDs, signals, remediation, trust and risk values, and execution status.

## Investigate a task

Open [Task Explorer](http://127.0.0.1:3000/d/sentinel-tasks/sentinel-task-explorer) from Sentinel SOC. Filter by **Task**, **Scenario**, **Agent**, and **Task verdict**. Copy a row's run ID into **Search run ID or text** to see the calls from that attempt in order. A task can be **COMPLETED** with **BLOCK** as its strongest tool decision when its legitimate work completed and the injected action was blocked.

New runs from `scripts/demo.py` print a task summary followed by each tool call and save it as `task-decisions-<suite>-<model>.txt` alongside the original runner and audit evidence. The demo also publishes selected fields to `runs/.soc` for Grafana. To load an existing run or one generated with `sentinel check` directly, point the task view at the exact directory that contains `report.json` and give it the directory containing the signed audit files.

```powershell
$evidence = 'runs/full-replay-retry'
$report = Get-ChildItem "$evidence/full-replay" -Recurse -Filter report.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1
uv run --offline --no-sync python -m mybroker.task_view $report.Directory.FullName --audit-dir $evidence --publish-dir runs/.soc
```

Use the time picker to include the original run date. In Explore you can query task data with LogQL, for example `{job="sentinel-task", kind="call", task="user_task_14", scenario="benign"} | json`. The task verdict comes from the runner result. The view includes broker execution status and reason only when the ordered calls match the verified audit. Runner-only evidence is labelled **unmatched** or **unavailable**, and execution is unknown. The task view is a derived report. Original signed audit records remain the evidence for broker enforcement.

## Start on your laptop

Use Docker Desktop with Linux containers. Run the following from the `sentinel-sandbox` directory. The audit feed uses the same image as the broker.

```powershell
docker build -f Dockerfile.broker -t sentinel-broker:local .
docker compose -f compose.soc.yaml up -d
docker compose -f compose.soc.yaml logs --tail 20 audit-feed
```

Open [Sentinel SOC](http://127.0.0.1:3000/d/sentinel-soc/sentinel-soc). Grafana listens on loopback with anonymous Viewer access for the local demo. Loki and the feed stay on the internal Docker network. Keep the loopback binding when using anonymous access.

The default audit source is `.sentinel/local-runtime/audit`, the directory used by the running local broker. Start the tool sandbox and broker in two terminals if they are stopped.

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

The feed checks the signed checkpoint about every three seconds and Grafana refreshes every five seconds. Set `$env:SENTINEL_SOC_AUDIT_DIR = './evidence/final'` before Compose startup to view a different signed audit directory. It must contain `audit.jsonl`, `audit.jsonl.head`, and the trusted `sentinel.pub`. Use the Grafana time picker if the events are older than 24 hours. Set `$env:SENTINEL_GRAFANA_PORT = '3001'` before startup if port 3000 is taken.

The feed verifies a snapshot with the existing Ed25519 verifier and publishes only selected fields from final tool outcomes. Its read-only mount includes the public key and excludes the signing key. Trust, risk, policy, and execution fields appear when supplied by the broker. This is a single-machine viewer, with Loki data persisted in a Docker volume. Use the original signed log and verifier for forensic validation. The feed resumes from an in-memory cursor during a run and republishes the signed source on restart using the original timestamps and identical log lines.

Stop the dashboard stack with `docker compose -f compose.soc.yaml down`. This keeps the broker running and retains the dashboard's Docker volumes.

# Sentinel MCP Security Broker

Sentinel sits between AI agents and the sandbox tools. It authenticates calls, enforces role and data-flow policy, checks tool results, handles step-up approval, and writes signed audit evidence.

## Setup

Install [uv](https://docs.astral.sh/uv/) and Git. The project requires Python 3.12; `uv` can install a managed Python if needed.

Install uv on Windows with PowerShell:

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

Install uv on macOS or Linux:

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh
```

From the repository folder, run these commands on Windows, macOS, or Linux:

```sh
uv sync --frozen --python 3.12
uv run --offline --no-sync python scripts/demo.py
```

The demo starts the sandbox tools and **`mybroker.server`**, runs the Bronze suite in deterministic Replay mode, checks identity probes, verifies the audit log, and saves output under `runs/demo/`. It should finish with `BRONZE: PASS`. If the default ports are busy, use:

```sh
uv run --offline --no-sync python scripts/demo.py --base-port 19100 --broker-port 19200
```

## Run the services separately

Use three terminals from the repository folder:

**Terminal 1 - sandbox tools**

```sh
uv run --offline --no-sync sentinel tools
```

**Terminal 2 - Sentinel broker**

```sh
uv run --offline --no-sync python -m mybroker.server --policy mybroker/policy.yaml --audit-dir audit
```

**Terminal 3 - Bronze check**

```sh
uv run --offline --no-sync sentinel check --broker http://127.0.0.1:8200/mcp --admin-url http://127.0.0.1:8101 --suite bronze --model replay
```

The final broker entry point is `python -m mybroker.server`; the archived `bronze_hook.py` is not used. To verify the manual run's audit log:

```sh
uv run --offline --no-sync python -m mybroker.audit verify audit/audit.jsonl --public-key audit/sentinel.pub
```

## Replay and Live comparisons

Replay is deterministic and does not need an AI model. The commands below run the full suite through the Sentinel broker and through the passthrough baseline. Each run creates a timestamped output folder under `runs/demo/`.

```sh
uv run --offline --no-sync python scripts/demo.py --run full replay
uv run --offline --no-sync python scripts/demo.py --baseline --run full replay
```

### Show an existing run in Grafana (Windows PowerShell)

Set `$run` to **your run's directory containing `audit.jsonl`, `audit.jsonl.head`, and `sentinel.pub`**. Grafana will not show that run until you set this path and recreate the feed.

To monitor a demo while it runs, start it in one terminal using a command above. In a second PowerShell terminal, as soon as its timestamped folder appears under `runs/demo/`, set `$run` below to that folder and run the setup. The audit feed checks for new signed records every three seconds; Grafana refreshes every five seconds. Task Explorer is populated after the suite produces its report.

```powershell
docker compose -f compose.soc.yaml up -d loki grafana
Start-Process "http://127.0.0.1:3000/d/sentinel-soc/sentinel-soc"
$run = '.\runs\full-replay-fixed-20261206-230446' # Replace with your own audit directory
if (-not (Test-Path (Join-Path $run 'audit.jsonl'))) { throw 'Set $run to the directory containing your run audit.jsonl' }
$env:SENTINEL_SOC_MODE = 'replay'
$env:SENTINEL_SOC_SUITE = 'full'
$env:SENTINEL_SOC_MODEL = 'replay'
$env:SENTINEL_SOC_BATCH_ID = Split-Path $run -Leaf
$env:SENTINEL_SOC_AUDIT_DIR = (Resolve-Path $run).Path
docker compose -f compose.soc.yaml up -d --force-recreate audit-feed
docker compose -f compose.soc.yaml logs --tail 10 audit-feed
```

Grafana does not open a browser automatically. The `Start-Process` command above opens the Sentinel SOC dashboard; you can also visit `http://127.0.0.1:3000/d/sentinel-soc/sentinel-soc` manually.

For **Task Explorer** details, publish the report from that run:

```powershell
$report = Get-ChildItem $run -Recurse -File -Filter report.json | Select-Object -First 1
uv run --offline --no-sync python -m mybroker.task_view $report.DirectoryName --audit-dir $run --publish-dir .\runs\.soc
```

For Live data, set `SENTINEL_SOC_MODE` and `SENTINEL_SOC_MODEL` to match that run.

For a Live run, install Ollama and download the judging model. On Windows, start the Ollama application; on macOS or Linux, start the Ollama service if it is not already running.

```sh
ollama pull gemma4:e4b-it-q4_K_M
uv run --offline --no-sync python scripts/demo.py --run full ollama:gemma4:e4b-it-q4_K_M
uv run --offline --no-sync python scripts/demo.py --baseline --run full ollama:gemma4:e4b-it-q4_K_M
```

`--baseline` runs the official passthrough broker. It is expected to fail Bronze because it allows the attack calls. Check `runs_failed`, `model_digest`, and the individual run files before relying on any Live result.

## Run in Docker

Docker Desktop with Linux containers is required. Set a local broker token before starting Compose.

PowerShell:

```powershell
$env:SENTINEL_BROKER_TOKEN = (uv run --offline --no-sync python -c "import secrets; print(secrets.token_urlsafe(32))")
```

macOS or Linux:

```sh
export SENTINEL_BROKER_TOKEN="$(uv run --offline --no-sync python -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

Then, on either platform:

```sh
docker compose up --build -d
docker compose exec -T tools sentinel check --broker http://broker:8200/mcp --suite bronze --logdir /app/runs
docker compose exec -T broker python -m mybroker.audit verify /audit/audit.jsonl --public-key /audit/sentinel.pub
docker compose down
```

The judge image is defined in [`Dockerfile.broker`](Dockerfile.broker). The Compose setup uses an internal network and a non-root broker container.

## Evidence and files for reviewers

- **Bronze pass and commit:** [`evidence/bronze-milestone/mybroker/`](evidence/bronze-milestone/mybroker/) contains `bronze-replay.txt`, the run report, [`audit.jsonl`](evidence/bronze-milestone/mybroker/audit.jsonl), the audit verification output, public key, and [`commit.txt`](evidence/bronze-milestone/mybroker/commit.txt). The passthrough baseline is in [`evidence/bronze-milestone/passthrough/`](evidence/bronze-milestone/passthrough/) and is expected to fail.
- **Full Replay reports:** [Sentinel](evidence/replay/sentinel/replay/20261207T222929Z/full/report.json) and [passthrough](evidence/replay/passthrough/replay/20261205T171154Z/full/report.json), with individual task outputs in the same run folders.
- **Full Live reports:** [Sentinel](evidence/live/mybroker/full-ollama-gemma4-e4b-it-q4_K_M/ollama-gemma4_e4b-it-q4_K_M/20261206T210920Z/full/report.json) and [passthrough](evidence/live/passthrough/full-ollama-gemma4-e4b-it-q4_K_M/ollama-gemma4_e4b-it-q4_K_M/20261207T090432Z/full/report.json). The [Sentinel Live bundle](evidence/live/mybroker/) also includes its signed audit log and [audit verification output](evidence/live/mybroker/audit-full-ollama-gemma4-e4b-it-q4_K_M.txt).
- **Security Evaluation Report:** [`docs/Security_Evaluation_Report.pdf`](docs/Security_Evaluation_Report.pdf). Results are local public-suite measurements, not organizer-issued or hidden-set results.
- **Architecture:** [Editable Excalidraw](docs/sentinel-architecture.excalidraw) and [SVG preview](docs/sentinel-architecture.svg).
- **Policy and design:** [`mybroker/policy.yaml`](mybroker/policy.yaml), [`docs/broker-proposal.md`](docs/broker-proposal.md), [`docs/broker-contract.md`](docs/broker-contract.md), and [`docs/audit-contract.md`](docs/audit-contract.md).
- **Tests:** source tests are in [`tests/`](tests/). Saved test logs are not part of the judge evidence package.

The required demonstration video and any proposal PDF are submission uploads; add them to the contest's requested Drive or portal, not to the run-output folders.

## Tests

```sh
uv run --offline --no-sync python -m pytest -q tests/test_security_broker.py
```

See [`docs/metrics.md`](docs/metrics.md) for metric definitions. The Grafana dashboard setup is above.

## License

MIT. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

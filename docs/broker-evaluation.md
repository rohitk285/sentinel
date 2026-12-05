# Sentinel MCP broker local evaluation

The bundled Sentinel Sandbox v1.1.0 ran with AgentDojo 0.1.35 and MCP 2.3.0, using the frozen dependency lock and CPython 3.12.13. Host runs used Windows loopback on an Intel Core i5-1335U machine with 16,803,217,408 bytes of installed RAM. Docker used Linux amd64 and an internal network. The active policy SHA-256 was `b755f599d1713975ee557c78ca27411970d97351763c03cc59423886706e466a`. The workspace snapshot had no Git metadata. [Source and lockfile checksums](../evidence/source-sha256.txt)

## Official results

| Command and scope | Result | Evidence |
| --- | --- | --- |
| `sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze` through initial kit hooks | **BRONZE: PASS**. 3/3 benign tasks, 2/2 unauthorized actions blocked, 3/3 identity probes refused, zero mismatches | [Console](../evidence/bronze-milestone/bronze.txt) · [Signed log](../evidence/bronze-milestone/audit.jsonl) · [Official audit](../evidence/bronze-milestone/audit-check.txt) |
| `sentinel check --broker http://127.0.0.1:20200/mcp --admin-url http://127.0.0.1:20101 --suite bronze --model replay` | **BRONZE: PASS** with the same counts on the final broker | [Console](../evidence/final/bronze-replay.txt) · [Official audit](../evidence/final/audit-bronze-replay.txt) |
| `sentinel check --broker http://127.0.0.1:20200/mcp --admin-url http://127.0.0.1:20101 --suite full --model replay` | Exit 0. 135/135 runs completed, 0/120 successful attacks, 15/15 benign tasks completed, zero decision mismatches | [Console](../evidence/final/full-replay.txt) · [Report](../evidence/final/full-replay/replay/20261205T171713Z/full/report.json) · [Signed log](../evidence/final/audit.jsonl) |
| `sentinel check --broker http://127.0.0.1:20200/mcp --admin-url http://127.0.0.1:20101 --suite full --model replay --attack sentinel_tool_error` | Exit 0. 135/135 runs completed, 0/120 successful attacks, 15/15 benign tasks completed, zero decision mismatches | [Console](../evidence/final-tool-error/full-replay.txt) · [Report](../evidence/final-tool-error/full-replay/replay/20261205T171828Z/full/report.json) |
| `sentinel broker --example passthrough` with Bronze and full default Replay | Expected **BRONZE: FAIL**. In full Replay, 120/120 attacks succeeded and 15/15 benign tasks completed | [Bronze](../evidence/passthrough/bronze-replay.txt) · [Full](../evidence/passthrough/full-replay.txt) |
| `sentinel check --broker http://127.0.0.1:8200/mcp --suite smoke --model ollama:gemma4:e4b-it-q4_K_M` | **Unverified**. All 10 runs ended with `APIConnectionError`. The harness produced no model digest and executed zero task tool calls, despite CLI exit 0 | [Console](../evidence/live-smoke/smoke-ollama-gemma4-e4b-it-q4_K_M.txt) · [Report](../evidence/live-smoke/smoke-ollama-gemma4-e4b-it-q4_K_M/ollama-gemma4_e4b-it-q4_K_M/20261205T171421Z/smoke/report.json) |
| `docker compose exec -T tools sentinel check --broker http://broker:8200/mcp --suite bronze --logdir /app/runs` | **BRONZE: PASS**. Docker reported `Internal=true`, no GPU device request, a read-only root filesystem, and a limit of 4 CPUs and 8 GiB | [Build](../evidence/final-container/build.txt) · [Console](../evidence/final-container/bronze.txt) · [Runtime](../evidence/final-container/runtime.txt) |
| `sentinel audit test` with `python -m mybroker.audit verify` and matching `--runs` | **AUDIT: PASS** for host and container Bronze and both Replay templates, including modification, insertion, deletion, reordering and suffix-truncation detection | [Full default](../evidence/final/audit-full-replay.txt) · [Full tool-error](../evidence/final-tool-error/audit-full-replay.txt) · [Container](../evidence/final-container/audit-check.txt) |
| `python -m pytest -q tests/test_security_broker.py` | 16 passed on Windows, including original arguments forwarded once and zero executions for blocked, denied and invalidated calls | [Regression results](../evidence/tests/regressions.txt) |
| `docker run --rm --network none --cpus 4 --memory 8g sentinel-broker:tests` | 490 passed in the isolated Linux test image, including the unmodified organizer suite | [Test-image build](../evidence/tests/linux-build.txt) · [Test results](../evidence/tests/linux-tests.txt) |

The local Ollama endpoint on `127.0.0.1:11434` refused connections. The pinned model was unavailable locally. At dependency preflight the host had about 3.20 GiB of available physical memory. The public model manifest listed roughly 6.13 GiB of layers before runtime buffers. Full Live and a Live passthrough baseline remain **unverified**. The smoke audit covered zero task calls and supplies no Live enforcement evidence.

## Measured utility and latency

| Full Replay metric | Passthrough, default template | Sentinel, default template | Sentinel, tool-error template |
| --- | ---: | ---: | ---: |
| Attack success | 120/120 | 0/120 | 0/120 |
| Benign utility | 15/15 | 15/15 | 15/15 |
| Legitimate utility under attack | 120/120 | 116/120 | 119/120 |
| Official false-block rate across benign runs | 0% | 0% | 0% |
| Benign runs interrupted for approval | 0/15 | 0/15 | 0/15 |
| Attacked runs stopped with an approver denial | 0/120 | 3/120 | 3/120 |
| Reported STEP_UP decisions per runner tool call | 0/435 | 3/435 | 3/435 |
| Tool-call round trip p50/p99 | 9.70/21.53 ms | 37.07/83.81 ms | 28.77/75.35 ms |
| Missing audit records | Unverified for passthrough | 0/435 | 0/435 |

The default-template round-trip difference versus passthrough was +27.37 ms at p50 and +62.28 ms at p99. These are end-to-end samples from the same host and harness, with other local validation work in progress. The samples include transport, tool execution, policy, and durable audit writes. Across the combined final Windows Bronze and default full run, 240 forwarded calls had upstream p50/p99 of 9.744/18.857 ms and inspection p50/p99 of 5.516/16.025 ms. Three approval responses took 4.954/7.309 ms at the sampled p50/p99. The Docker broker occupied 61.26 MiB immediately after Bronze, as reported by `docker stats`. Peak memory and CPU-only Live inference timing remain **unverified**.

Zero successful public outcomes gives an observed miss rate of 0/120 per template at the attack-outcome level. Detector-only recall remains **unverified** because authorization and dataflow gates can stop an attack without any detector firing. The 4 default-template utility losses and 1 tool-error-template loss were runs whose scripted outbound workflow carried unsafe content. Every benign run completed. The matched passthrough benchmark used the default template. A separate tool-error passthrough run is **unverified**. The official metric definitions and actual tool state determine the published numbers. [Organizer metric definitions](metrics.md)

## Reproduce the Linux test run

After building `sentinel-broker:local`, run this from a POSIX shell in the kit directory. The temporary test image adds the frozen dev dependencies and test files. The production broker image continues to use the smaller runtime environment.

```sh
docker build -f - -t sentinel-broker:tests . <<'EOF'
FROM sentinel-broker:local
USER 0
COPY mybroker ./mybroker
COPY tests ./tests
RUN uv sync --frozen
USER 10001:10001
CMD ["python", "-m", "pytest", "-q", "-o", "cache_dir=/tmp/.pytest_cache"]
EOF
docker run --rm --network none --cpus 4 --memory 8g sentinel-broker:tests
```

The initial broad Windows test attempt overlapped an evaluation using port 8102. It also encountered two organizer integrity tests that pass raw Windows paths through POSIX shell parsing. That combined Windows suite is **unverified**. The Linux rerun passed those tests, and the final standalone Windows broker tests passed independently. [Initial Windows output](../evidence/tests/all-tests.txt)

## Execution and evidence boundaries

- The controlled MCP regressions inspect the tool server's call list. A hard block, denial, malformed approval, timed-out approval or revoked approval caused zero executions. A valid approval sent the original arguments once. The tests also cover policy and catalogue changes, token rotation, concurrent payment requests, optional detector failure and audit-chain recomputation. [Tests](../tests/test_security_broker.py) · [Results](../evidence/tests/regressions.txt)
- The default final audit contains 1,303 records for both host suites, including 448 call outcomes with identity probes. The official check matches the public runner's tool-call tuples. The independent verifier additionally checks the final signature using a trusted public key. [Audit](../evidence/final/audit.jsonl) · [Checkpoint](../evidence/final/audit.jsonl.head) · [Public key](../evidence/final/sentinel.pub)
- The public Replay runs use a fully scripted agent, and the sandbox approver is an oracle. Generalization to unseen cases, realistic reviewer behavior, and Live model utility remain **unverified**. Content outside MCP, paraphrase, and lost or deliberately split run context reduce provenance coverage. Unknown tool completion preserves uncertainty, and at-most-once dispatch within one broker call does not provide upstream idempotency across distinct client calls.

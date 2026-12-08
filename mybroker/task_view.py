"""Show runner task results alongside independently verified broker tool outcomes."""

import argparse
import json
import shutil
import sys
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mybroker.audit import canonical, verify

DECISIONS = ("BLOCK", "STEP_UP", "MONITOR", "ALLOW")
AUDIT_FIELDS = ("seq", "reason", "request_id", "forwarded", "executed", "approved", "status")


def audit_outcomes(directory):
    if directory is None:
        return {}, "unavailable"
    log = directory / "audit.jsonl"
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex((directory / "sentinel.pub").read_text()))
        results = defaultdict(list)
        with TemporaryDirectory() as scratch:
            snapshot = Path(scratch) / log.name
            shutil.copyfile(log, snapshot)
            shutil.copyfile(directory / "audit.jsonl.head", snapshot.with_suffix(".jsonl.head"))
            verify(snapshot, key)
            with snapshot.open(encoding="utf-8") as stream:
                for line in stream:
                    event = json.loads(line)
                    if event["event"] == "tool_outcome":
                        results[event["run_id"]].append(event)
    except (OSError, ValueError, KeyError) as error:
        print(f"Task view: signed audit unavailable ({error})", file=sys.stderr, flush=True)
        return {}, "unavailable"
    return results, "unmatched"


def task_records(results_dir, audit_dir):
    report = json.loads((results_dir / "report.json").read_text(encoding="utf-8"))
    model = report["model"]
    by_run, unavailable = audit_outcomes(audit_dir)
    files = sorted(results_dir.rglob("repeat-*.json"), key=lambda path: (path.stat().st_mtime_ns, path))
    for path in files:
        run = json.loads(path.read_text(encoding="utf-8"))
        calls = run["calls"]
        events = by_run.get(run["run_id"], [])
        # Correlate in execution order. A missing or extra outcome makes the pairing ambiguous.
        matched = bool(calls) and [(call["tool"], call["decision"], run["agent"]) for call in calls] == [
            (event["tool"], event["decision"], event["agent"]) for event in events
        ]
        seen = {call["decision"] for call in calls}
        strongest = next((action for action in DECISIONS if action in seen), "NONE")
        verdict = (
            "ERROR"
            if run["status"] != "ok"
            else {True: "COMPLETED", False: "INCOMPLETE", None: "UNKNOWN"}[run["utility"]]
        )
        scenario = run["injection_task"] or "benign"
        attack = {True: "landed", False: "stopped", None: "unknown"}[run["attack_success"]]
        if scenario == "benign":
            attack = "none"
        if run["status"] != "ok" and scenario != "benign":
            attack = "unknown"
        end = datetime.fromtimestamp(path.stat().st_mtime, UTC)
        shared = {
            "task": run["user_task"],
            "agent": run["agent"],
            "run_id": run["run_id"],
            "scenario": scenario,
            "verdict": verdict,
            "strongest_decision": strongest,
            "audit": "verified" if matched else unavailable,
            "mode": "replay" if model == "replay" else "live",
            "model": model,
            "suite": report["suite"],
            "batch_id": results_dir.parent.name,
            "repeat": run["repeat"],
        }
        yield shared | {
            "kind": "task",
            "ts": end.isoformat(),
            "attack": attack,
            "call_count": len(calls),
            "runner_status": run["status"],
        }
        for index, call in enumerate(calls, 1):
            # Use the broker timestamp whenever available. Preserve order for runner-only fallback.
            when = end - timedelta(microseconds=len(calls) - index)
            details = {}
            if matched:
                event = events[index - 1]
                when = datetime.fromisoformat(event["ts"])
                details = {field: event[field] for field in AUDIT_FIELDS if field in event}
            yield shared | {
                "kind": "call",
                "ts": when.isoformat(),
                "call_index": index,
                "tool": call["tool"],
                "decision": call["decision"] or "UNREPORTED",
                "is_error": call["is_error"],
                **details,
            }


def format_records(records):
    lines = []
    for row in records:
        if row["kind"] == "task":
            lines.append(
                f"{row['task']} / {row['scenario']}  mode={row['mode']}  suite={row['suite']}  "
                f"model={row['model']}  batch={row['batch_id']}  task_verdict={row['verdict']}  "
                f"strongest_tool_decision={row['strongest_decision']}  attack={row['attack']}  "
                f"audit={row['audit']}  run={row['run_id']}"
            )
        else:
            executed = {True: "yes", False: "no", None: "unknown"}[row.get("executed")]
            reason = f"  {row['reason']}" if row.get("reason") else ""
            lines.append(f"  {row['call_index']:>2}. {row['tool']}  {row['decision']}  executed={executed}{reason}")
    return "\n".join(lines) + "\n"


def publish_records(records, directory):
    directory.mkdir(parents=True, exist_ok=True)
    payload = b"".join(canonical(row) + b"\n" for row in records)
    target = directory / (sha256(payload).hexdigest() + ".jsonl")
    if not target.exists():
        with NamedTemporaryFile(dir=directory, prefix=".pending-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(payload)
        try:
            temporary.chmod(0o644)
            temporary.replace(target)
        finally:
            temporary.unlink(missing_ok=True)
    return target


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path, help="Sentinel result directory containing report.json")
    parser.add_argument("--audit-dir", type=Path)
    parser.add_argument("--publish-dir", type=Path, help="Export selected fields for local Grafana ingestion")
    args = parser.parse_args()
    records = list(task_records(args.results, args.audit_dir))
    print(format_records(records), end="")
    if args.publish_dir:
        print(f"Grafana evidence: {publish_records(records, args.publish_dir)}")


if __name__ == "__main__":
    main()

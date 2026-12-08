"""Publish final tool outcomes from a verified, read-only snapshot of the broker audit."""

import json
import os
import shutil
import time
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mybroker.audit import verify

SOURCE = Path("/source")
TASKS = Path("/task-exports")
FIELDS = (
    "seq",
    "ts",
    "agent",
    "tool",
    "decision",
    "reason",
    "remediation",
    "status",
    "executed",
    "forwarded",
    "approved",
    "risk_score",
    "trust_before",
    "trust_after",
    "policy_ids",
    "signals",
    "flags",
    "classification",
    "destination",
    "run_id",
    "request_id",
)
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
CONTEXT_FIELDS = ("mode", "suite", "model", "batch_id")


def source_context():
    return {
        field: os.environ.get(f"SENTINEL_SOC_{field.upper()}", "unknown").strip() or "unknown"
        for field in CONTEXT_FIELDS
    }


def loki_entry(row):
    elapsed = datetime.fromisoformat(row["ts"]) - EPOCH
    timestamp = str((elapsed.days * 86400 + elapsed.seconds) * 10**9 + elapsed.microseconds * 1000)
    return [timestamp, json.dumps(row, sort_keys=True)]


def push(labels, values):
    values.sort(key=lambda row: int(row[0]))
    for start in range(0, len(values), 200):
        data = json.dumps({"streams": [{"stream": labels, "values": values[start : start + 200]}]}).encode()
        request = Request("http://loki:3100/loki/api/v1/push", data, {"Content-Type": "application/json"})
        try:
            with build_opener(ProxyHandler({})).open(request, timeout=5):
                pass
        except HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace").strip()
            message = f"Loki rejected push with HTTP {error.code}"
            if detail:
                message += f": {detail}"
            raise ValueError(message) from error


def publish_task_export(path):
    streams = defaultdict(list)
    label_names = ("kind", "mode", "suite", "model", "task", "scenario", "agent", "verdict")
    with path.open(encoding="utf-8") as source:
        for line in source:
            row = json.loads(line)
            labels = {name: str(row.get(name, "unknown")) for name in label_names}
            streams[tuple(labels[name] for name in label_names)].append(loki_entry(row))
    for keys, values in streams.items():
        push(dict(zip(label_names, keys)) | {"job": "sentinel-task", "batch": path.stem}, values)
    return sum(map(len, streams.values()))


def publish(snapshot, log_id, offset, context):
    streams = defaultdict(list)
    with snapshot.open(encoding="utf-8") as source:
        for line in source:
            event = json.loads(line)
            if event["seq"] < offset or event["event"] != "tool_outcome":
                continue
            row = {key: event[key] for key in FIELDS if key in event} | context
            streams[(event["agent"], event["decision"])].append(loki_entry(row))
    for (agent, decision), values in streams.items():
        labels = {
            "job": "sentinel-audit",
            "agent": agent,
            "decision": decision,
            "audit_log": log_id,
            **{field: context[field] for field in ("mode", "suite", "model")},
        }
        push(labels, values)
    return sum(map(len, streams.values()))


def main():
    last_checkpoint, cursor, last_error = None, {}, None
    published, task_errors, key = set(), {}, None
    context = source_context()
    with TemporaryDirectory() as scratch:
        snapshot = Path(scratch) / "audit.jsonl"
        checkpoint = snapshot.with_suffix(".jsonl.head")
        while True:
            for path in sorted(TASKS.glob("*.jsonl")):
                if path in published:
                    continue
                try:
                    sent = publish_task_export(path)
                except (OSError, ValueError, KeyError) as error:
                    if task_errors.get(path) != str(error):
                        print(f"Task export waiting: {path.name}: {error}", flush=True)
                        task_errors[path] = str(error)
                else:
                    published.add(path)
                    task_errors.pop(path, None)
                    print(f"Published {sent} task and call rows from {path.name}", flush=True)
            try:
                observed = (SOURCE / "audit.jsonl.head").read_bytes()
                if observed != last_checkpoint:
                    if key is None:
                        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex((SOURCE / "sentinel.pub").read_text()))
                    shutil.copyfile(SOURCE / "audit.jsonl", snapshot)
                    checkpoint.write_bytes(observed)
                    head = verify(snapshot, key)
                    log_id, count = head["log_id"], head["count"]
                    offset = cursor.get(log_id, 0)
                    if count < offset:
                        raise ValueError("checkpoint rolled back")
                    sent = publish(snapshot, log_id, offset, context)
                    cursor[log_id] = count
                    last_checkpoint = observed
                    print(f"Verified {count} audit records. Published {sent} new tool outcomes.", flush=True)
                last_error = None
            except (OSError, ValueError, KeyError) as error:
                # A writer may advance between the copy and checkpoint verification. Retry the next snapshot.
                if str(error) != last_error:
                    print(f"Audit feed waiting: {error}", flush=True)
                    last_error = str(error)
            time.sleep(3)


if __name__ == "__main__":
    main()

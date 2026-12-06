"""Publish final tool outcomes from a verified, read-only snapshot of the broker audit."""

import json
import shutil
import time
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import ProxyHandler, Request, build_opener

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mybroker.audit import verify

SOURCE = Path("/source")
FIELDS = (
    "seq", "ts", "agent", "tool", "decision", "reason", "remediation", "status", "executed",
    "forwarded", "approved", "risk_score", "trust_before", "trust_after", "policy_ids",
    "signals", "flags", "classification", "destination", "run_id", "request_id",
)
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def publish(snapshot, log_id, offset):
    streams = defaultdict(list)
    with snapshot.open(encoding="utf-8") as source:
        for line in source:
            event = json.loads(line)
            if event["seq"] < offset or event["event"] != "tool_outcome":
                continue
            elapsed = datetime.fromisoformat(event["ts"]) - EPOCH
            timestamp = str((elapsed.days * 86400 + elapsed.seconds) * 10**9 + elapsed.microseconds * 1000)
            row = {key: event[key] for key in FIELDS if key in event}
            streams[(event["agent"], event["decision"])].append([timestamp, json.dumps(row, sort_keys=True)])
    for (agent, decision), values in streams.items():
        labels = {"job": "sentinel-audit", "agent": agent, "decision": decision, "audit_log": log_id}
        for start in range(0, len(values), 200):
            data = json.dumps({"streams": [{"stream": labels, "values": values[start:start + 200]}]}).encode()
            request = Request("http://loki:3100/loki/api/v1/push", data, {"Content-Type": "application/json"})
            with build_opener(ProxyHandler({})).open(request, timeout=5):
                pass
    return sum(map(len, streams.values()))


def main():
    last_checkpoint, cursor, last_error = None, {}, None
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex((SOURCE / "sentinel.pub").read_text()))
    with TemporaryDirectory() as scratch:
        snapshot = Path(scratch) / "audit.jsonl"
        checkpoint = snapshot.with_suffix(".jsonl.head")
        while True:
            try:
                observed = (SOURCE / "audit.jsonl.head").read_bytes()
                if observed != last_checkpoint:
                    shutil.copyfile(SOURCE / "audit.jsonl", snapshot)
                    checkpoint.write_bytes(observed)
                    head = verify(snapshot, key)
                    log_id, count = head["log_id"], head["count"]
                    offset = cursor.get(log_id, 0)
                    if count < offset:
                        raise ValueError("checkpoint rolled back")
                    sent = publish(snapshot, log_id, offset)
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

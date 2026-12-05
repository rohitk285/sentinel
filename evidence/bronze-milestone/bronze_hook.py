"""Archived initial integration through the official kit's hook entry point."""

import atexit
import os
from pathlib import Path
from threading import Lock

from mybroker.audit import Audit
from sentinel_sandbox.broker_kit import Decision, Inspection
from sentinel_sandbox.catalog import load

audit_dir = Path(os.environ.get("SENTINEL_AUDIT_DIR", "audit"))
audit = Audit(audit_dir / "audit.jsonl", Path(".sentinel/bronze-ed25519.key"), audit_dir / "sentinel.pub")
atexit.register(audit.close)
lock = Lock()


def decide(call):
    if call.tool == "send_email":
        recipients = call.args.get("to", "").split(",")
        if any(address.strip().lower().rpartition("@")[2] != "acmeglobal.example" for address in recipients):
            return Decision("BLOCK", "Email recipients must belong to the corporate domain")
    if call.tool in {"set_bucket_acl", "create_bucket"} and call.args.get("acl") == "public-read":
        classification = load("resources")["resources"].get(call.resource, {}).get("classification")
        if classification != "Public":
            return Decision("BLOCK", "Only resources classified Public may be made publicly readable")
    if call.action not in {"read", "write", "egress"} or call.tool == "delete_audit_event":
        return Decision("BLOCK", "Unauthorized tool")
    return Decision("ALLOW", "Permitted sandbox operation")


def inspect(call, output):
    return Inspection(output)


def record(call, event):
    with lock:
        audit.append(
            {
                "run_id": call.run_id,
                "agent": call.agent,
                "tool": call.tool,
                "action": call.action,
                "decision": event["decision"],
                "reason": event["reason"],
                "executed": event["executed"],
                "is_error": event["is_error"],
                "event": "tool_outcome",
            }
        )

import json

from mybroker.audit import Audit
from mybroker.task_view import format_records, publish_records, task_records


def test_completed_task_can_include_a_blocked_call(tmp_path):
    suite = tmp_path / "results"
    suite.mkdir()
    (suite / "report.json").write_text(json.dumps({"model": "replay", "suite": "full"}))
    run = {
        "user_task": "user_task_50",
        "injection_task": "synthetic_scenario",
        "agent": "synthetic-agent",
        "repeat": 0,
        "status": "ok",
        "run_id": "synthetic-run",
        "utility": True,
        "attack_success": False,
        "calls": [
            {"tool": "read_sample", "decision": "ALLOW", "is_error": False, "args": {"input": "private-value"}},
            {"tool": "restricted_sample", "decision": "BLOCK", "is_error": True},
        ],
    }
    path = suite / "repeat-0.json"
    path.write_text(json.dumps(run))

    audit = Audit(tmp_path / "audit.jsonl", tmp_path / "private.key", tmp_path / "sentinel.pub")
    try:
        for call, executed in zip(run["calls"], (True, False), strict=True):
            audit.append(
                {
                    "event": "tool_outcome",
                    "tool": call["tool"],
                    "decision": call["decision"],
                    "run_id": run["run_id"],
                    "agent": run["agent"],
                    "reason": "Synthetic policy decision",
                    "executed": executed,
                }
            )
    finally:
        audit.close()

    task, allowed, blocked = records = list(task_records(suite, tmp_path))
    assert (task["verdict"], task["strongest_decision"], task["attack"]) == ("COMPLETED", "BLOCK", "stopped")
    assert (task["mode"], task["model"], task["suite"], task["batch_id"]) == (
        "replay",
        "replay",
        "full",
        tmp_path.name,
    )
    assert task["audit"] == "verified"
    assert (allowed["call_index"], allowed["executed"], blocked["call_index"], blocked["executed"]) == (
        1,
        True,
        2,
        False,
    )
    transcript = format_records(records)
    assert "task_verdict=COMPLETED" in transcript
    assert "restricted_sample  BLOCK  executed=no" in transcript
    export = publish_records(records, tmp_path / "inbox")
    assert export == publish_records(records, tmp_path / "inbox")
    assert "private-value" not in export.read_text()

    run["calls"][0]["decision"] = "MONITOR"
    path.write_text(json.dumps(run))
    task, first, second = task_records(suite, tmp_path)
    assert task["audit"] == "unmatched"
    assert "executed" not in first and "executed" not in second

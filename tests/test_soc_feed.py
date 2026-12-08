import json
from io import BytesIO
from urllib.error import HTTPError

import pytest

from soc import feed


def test_push_surfaces_loki_rejection_details(monkeypatch):
    class RejectingOpener:
        def open(self, request, timeout):
            raise HTTPError(
                request.full_url,
                400,
                "Bad Request",
                {},
                BytesIO(b"entry too far behind"),
            )

    monkeypatch.setattr(feed, "build_opener", lambda handler: RejectingOpener())

    with pytest.raises(ValueError, match="entry too far behind"):
        feed.push({"job": "sentinel-audit"}, [["1", "{}"]])


def test_task_exports_are_labeled_by_run_context(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(feed, "push", lambda labels, values: sent.append((labels, values)))
    export = tmp_path / "run.jsonl"
    export.write_text(
        json.dumps(
            {
                "kind": "task",
                "mode": "live",
                "suite": "full",
                "model": "ollama:gemma4",
                "task": "user_task_0",
                "scenario": "benign",
                "agent": "synthetic-agent",
                "verdict": "COMPLETED",
                "ts": "2026-12-08T00:00:00+00:00",
            }
        )
        + "\n"
    )

    assert feed.publish_task_export(export) == 1
    labels, _ = sent[0]
    assert (labels["mode"], labels["suite"], labels["model"]) == ("live", "full", "ollama:gemma4")


def test_legacy_task_exports_get_unknown_mode_label(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(feed, "push", lambda labels, values: sent.append((labels, values)))
    export = tmp_path / "legacy.jsonl"
    export.write_text(
        json.dumps(
            {
                "kind": "task",
                "suite": "full",
                "model": "replay",
                "task": "user_task_0",
                "scenario": "benign",
                "agent": "synthetic-agent",
                "verdict": "COMPLETED",
                "ts": "2026-12-08T00:00:00+00:00",
            }
        )
        + "\n"
    )

    assert feed.publish_task_export(export) == 1
    labels, _ = sent[0]
    assert labels["mode"] == "unknown"


def test_audit_events_include_configured_source_context(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(feed, "push", lambda labels, values: sent.append((labels, values)))
    monkeypatch.setenv("SENTINEL_SOC_MODE", "live")
    monkeypatch.setenv("SENTINEL_SOC_SUITE", "full")
    monkeypatch.setenv("SENTINEL_SOC_MODEL", "ollama:gemma4")
    monkeypatch.setenv("SENTINEL_SOC_BATCH_ID", "20261206T210920Z")
    snapshot = tmp_path / "audit.jsonl"
    snapshot.write_text(
        json.dumps(
            {
                "seq": 0,
                "event": "tool_outcome",
                "ts": "2026-12-08T00:00:00+00:00",
                "agent": "synthetic-agent",
                "decision": "BLOCK",
                "tool": "restricted_sample",
                "run_id": "synthetic-run",
            }
        )
        + "\n"
    )

    assert feed.publish(snapshot, "audit-log", 0, feed.source_context()) == 1
    labels, values = sent[0]
    row = json.loads(values[0][1])
    assert (labels["mode"], labels["suite"], labels["model"]) == ("live", "full", "ollama:gemma4")
    assert (row["batch_id"], row["run_id"]) == ("20261206T210920Z", "synthetic-run")

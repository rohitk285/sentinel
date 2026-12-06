import os
import sys

import pytest

from scripts.demo import capture, summarize_run_line


@pytest.mark.parametrize(
    ("decisions", "strongest"),
    [
        ("ALLOW,BLOCK,MONITOR", "BLOCK"),
        ("ALLOW,MONITOR,STEP_UP", "STEP_UP"),
        ("ALLOW,MONITOR", "MONITOR"),
        ("ALLOW", "ALLOW"),
        ("-", "-"),
    ],
)
def test_demo_reports_one_strongest_decision(decisions, strongest):
    prefix = "user_task_7    benign             ok     utility=True"
    assert summarize_run_line(f"{prefix} decisions={decisions} 0.2s\n") == (
        f"{prefix} strongest_decision={strongest} 0.2s\n"
    )


def test_demo_preserves_original_runner_output_in_evidence(tmp_path, capsys):
    row = "user_task_7    benign             ok     utility=True decisions=ALLOW,MONITOR 0.2s"
    evidence = tmp_path / "runner.txt"
    status = capture(
        [sys.executable, "-c", f"print({row!r}); print('results: /tmp/runner')"],
        evidence,
        os.environ,
        format_line=summarize_run_line,
    )

    assert status == 0
    assert capsys.readouterr().out.splitlines() == [
        row.replace("decisions=ALLOW,MONITOR", "strongest_decision=MONITOR"),
        "results: /tmp/runner",
    ]
    assert evidence.read_text(encoding="utf-8").splitlines()[0] == row

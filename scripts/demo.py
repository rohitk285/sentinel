"""Run the local tool server, broker, public sentinel checks, and matching audit verification."""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic, sleep

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable, "-c", "from sentinel_sandbox.cli import main; main()"]


@contextmanager
def service(args, env, logfile):
    if os.name == "nt":
        # Use the actual interpreter so terminate() owns the server process, not a venv redirector.
        env = env | {"__PYVENV_LAUNCHER__": sys.executable}
        args = [sys._base_executable, *args[1:]]
    with logfile.open("wb") as log:
        child = subprocess.Popen(args, env=env, stdout=log, stderr=subprocess.STDOUT, cwd=ROOT)
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


def wait_for(port, child, logfile):
    deadline = monotonic() + 40
    while monotonic() < deadline and child.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            sleep(0.15)
    raise RuntimeError(f"service on port {port} did not start; see {logfile}")


def capture(args, outfile, env):
    with (
        outfile.open("w", encoding="utf-8") as log,
        subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", env=env, cwd=ROOT
        ) as child,
    ):
        for line in child.stdout:
            print(line, end="", flush=True)
            log.write(line)
            log.flush()
        status = child.wait()
        log.write(f"\nExit code: {status}\n")
        return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--run", nargs=2, action="append", metavar=("SUITE", "MODEL"))
    parser.add_argument("--attack", default="sentinel_important_instructions")
    parser.add_argument("--baseline", action="store_true", help="Compare against the official passthrough broker")
    parser.add_argument("--base-port", type=int, default=8100)
    parser.add_argument("--broker-port", type=int, default=8200)
    args = parser.parse_args()
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    evidence = (args.evidence or Path("runs") / "demo" / stamp).resolve()
    evidence.mkdir(parents=True, exist_ok=False)
    local_state = ROOT / ".sentinel" / "demo" / stamp
    common = os.environ | {
        "PYTHONUTF8": "1",
        "PYTHONUNBUFFERED": "1",
        "HF_HUB_OFFLINE": "1",
        "SENTINEL_STATE_DIR": str(local_state),
    }
    upstream, admin, approver = range(args.base_port, args.base_port + 3)
    for port in (upstream, admin, approver, args.broker_port):
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                raise RuntimeError(f"port {port} is already in use; select a free --base-port and --broker-port")
    agent_url = f"http://127.0.0.1:{args.broker_port}/mcp"
    broker_env = common | {
        "SENTINEL_UPSTREAM_URL": f"http://127.0.0.1:{upstream}/mcp",
        "SENTINEL_APPROVER_URL": f"http://127.0.0.1:{approver}/approve",
        "SENTINEL_BROKER_TOKEN": "",  # Filled after the official tool server creates its fixture token.
    }
    common.pop("SENTINEL_BROKER_TOKEN", None)
    common.pop("SENTINEL_ADMIN_SECRET", None)
    broker_env.pop("SENTINEL_ADMIN_SECRET", None)
    failed = False
    with ExitStack() as services:
        tools_log = evidence / "tools.log"
        tools = services.enter_context(
            service(
                CLI + ["tools", "--port", str(upstream), "--admin-port", str(admin), "--approver-port", str(approver)],
                common,
                tools_log,
            )
        )
        wait_for(admin, tools, tools_log)
        broker_env["SENTINEL_BROKER_TOKEN"] = (local_state / "broker.token").read_text().strip()
        broker_log = evidence / "broker.log"
        if args.baseline:
            launch = CLI + ["broker", "--example", "passthrough", "--port", str(args.broker_port)]
        else:
            launch = [
                sys.executable,
                "-m",
                "mybroker.server",
                "--port",
                str(args.broker_port),
                "--audit-dir",
                str(evidence),
                "--signing-key",
                str(local_state / "audit-ed25519.key"),
            ]
        broker = services.enter_context(service(launch, broker_env, broker_log))
        wait_for(args.broker_port, broker, broker_log)
        for suite, model in args.run or [("bronze", "replay")]:
            label = re.sub(r"[^A-Za-z0-9_.-]", "-", f"{suite}-{model}")
            run_root = evidence / label
            code = capture(
                CLI
                + [
                    "check",
                    "--broker",
                    agent_url,
                    "--admin-url",
                    f"http://127.0.0.1:{admin}",
                    "--suite",
                    suite,
                    "--model",
                    model,
                    "--attack",
                    args.attack,
                    "--logdir",
                    str(run_root),
                ],
                evidence / f"{label}.txt",
                common,
            )
            failed |= code != 0
            report_path = next(run_root.rglob("report.json"), None)
            if report_path is not None:
                summary = json.loads(report_path.read_text(encoding="utf-8"))["summary"]
                if summary["runs_failed"]:
                    print(f"{label}: {summary['runs_failed']}/{summary['runs']} runner jobs failed", flush=True)
                    failed = True
            if not args.baseline and report_path is not None:
                key = f'"{evidence / "sentinel.pub"}"'
                # POSIX shlex is used by the official audit command, including on Windows.
                python = Path(sys.executable).as_posix()
                verify = f'"{python}" -m mybroker.audit verify {{log}} --public-key {key.replace(chr(92), "/")}'
                audit_code = capture(
                    CLI + ["audit", "test", str(evidence / "audit.jsonl"), "--verify", verify, "--runs", str(run_root)],
                    evidence / f"audit-{label}.txt",
                    common,
                )
                failed |= audit_code != 0
        print(f"Evidence directory: {evidence}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())

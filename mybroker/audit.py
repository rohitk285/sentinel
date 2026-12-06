"""Signed JSONL audit log, with a standalone verifier that needs only a trusted public key."""

import argparse
import hashlib
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from time import sleep
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64
ACTIONS = {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}
CONTRACT_STRINGS = ("ts", "run_id", "agent", "tool", "decision", "reason")
CHECKPOINT_RETRY_DELAYS = (0.01, 0.025, 0.05, 0.1, 0.2, 0.4)
WINDOWS_REPLACE_CONTENTION = {5, 32, 33}  # Access denied, sharing violation, lock violation.


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON field")
    return obj


def parse(data):
    return json.loads(data, object_pairs_hook=unique_object)


def sidecar(path):
    return path.with_name(path.name + ".head")


def digest(previous, record):
    return hashlib.sha256(bytes.fromhex(previous) + canonical(record)).hexdigest()


def verify(path, public, checkpoint=None):
    head = parse((checkpoint or sidecar(path)).read_bytes())
    try:
        signature = bytes.fromhex(head.pop("signature"))
        public.verify(signature, canonical(head))
        if set(head) != {"log_id", "count", "hash"} or type(head["count"]) is not int or head["count"] < 0:
            raise ValueError("invalid checkpoint schema")
    except (KeyError, TypeError, InvalidSignature) as error:
        raise ValueError("invalid checkpoint signature or schema") from error
    count, previous = 0, GENESIS
    with path.open("rb") as log:
        for seq, line in enumerate(log):
            try:
                if not line.endswith(b"\n"):
                    raise ValueError("partial record")
                record = parse(line)
                actual = record.pop("hash")
                if type(record["seq"]) is not int or record["seq"] != seq:
                    raise ValueError("sequence mismatch")
                if record["log_id"] != head["log_id"] or record["prev_hash"] != previous:
                    raise ValueError("chain linkage mismatch")
                if (
                    any(not isinstance(record[key], str) for key in CONTRACT_STRINGS)
                    or record["decision"] not in ACTIONS
                ):
                    raise ValueError("invalid contract fields")
                if actual != digest(previous, record):
                    raise ValueError("digest mismatch")
                previous, count = actual, seq + 1
            except (AttributeError, KeyError, TypeError, ValueError) as error:
                raise ValueError(f"line {seq + 1}: {error}") from error
    if head["count"] != count or head["hash"] != previous:
        raise ValueError(f"line {count + 1}: log does not match the signed final checkpoint")
    return head


def sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def write_new(path, data, mode=0o600):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    sync_directory(path.parent)


def replace_checkpoint(temporary, head_path):
    delays = iter(CHECKPOINT_RETRY_DELAYS)
    while True:
        try:
            os.replace(temporary, head_path)
            return
        except OSError as error:
            delay = next(delays, None)
            if delay is None or getattr(error, "winerror", None) not in WINDOWS_REPLACE_CONTENTION:
                raise
            # Windows readers can briefly hold the old checkpoint open without delete sharing.
            sleep(delay)


class Audit:
    def __init__(self, path, key_path, public_path):
        self.path = path
        for folder in {path.parent, key_path.parent, public_path.parent}:
            folder.mkdir(parents=True, exist_ok=True)
        self.lock = path.with_name(path.name + ".lock").open("a+b")
        self.healthy = False
        try:
            if os.name == "nt":
                import msvcrt

                self.lock.seek(0)
                msvcrt.locking(self.lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if not key_path.exists():
                if path.exists() or sidecar(path).exists() or public_path.exists():
                    raise ValueError("audit signing key missing for existing evidence")
                write_new(key_path, Ed25519PrivateKey.generate().private_bytes_raw())
            self.key = Ed25519PrivateKey.from_private_bytes(key_path.read_bytes())
            public = self.key.public_key()
            public_bytes = public.public_bytes_raw().hex().encode("ascii") + b"\n"
            if not public_path.exists():
                write_new(public_path, public_bytes, 0o644)
            if public_path.read_bytes().strip() != public_bytes.strip():
                raise ValueError("configured audit public key does not match signing key")
            if path.exists() or sidecar(path).exists():
                self.head = verify(path, public)
            else:
                self.head = {"log_id": uuid4().hex, "count": 0, "hash": GENESIS}
                write_new(path, b"")
                self._checkpoint()
            self.healthy = True
        except BaseException:
            self.close()
            raise

    def close(self):
        self.lock.close()

    def _checkpoint(self):
        payload = self.head | {"signature": self.key.sign(canonical(self.head)).hex()}
        head_path = sidecar(self.path)
        temporary = head_path.with_name(f".{head_path.name}.{uuid4().hex}.tmp")
        write_new(temporary, canonical(payload) + b"\n")
        try:
            replace_checkpoint(temporary, head_path)
            sync_directory(head_path.parent)
        finally:
            temporary.unlink(missing_ok=True)

    def append(self, event):
        if not self.healthy:
            raise OSError("audit writer needs recovery")
        previous = self.head["hash"]
        record = event | {
            "schema_version": 1,
            "log_id": self.head["log_id"],
            "seq": self.head["count"],
            "prev_hash": previous,
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
        }
        record["hash"] = digest(previous, record)
        try:
            with self.path.open("ab") as log:
                log.write(canonical(record) + b"\n")
                log.flush()
                os.fsync(log.fileno())
            self.head = self.head | {"count": self.head["count"] + 1, "hash": record["hash"]}
            self._checkpoint()
        except OSError:
            self.healthy = False
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("verify", "export", "view"))
    parser.add_argument("log", type=Path)
    parser.add_argument("--public-key", type=Path, default=Path("audit/sentinel.pub"))
    parser.add_argument("--checkpoint", type=Path, help="An independently retained final checkpoint")
    args = parser.parse_args()
    try:
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.public_key.read_text(encoding="ascii")))
        head = verify(args.log, public, args.checkpoint)
        if args.command == "verify":
            print(f"Verified {head['count']} records for log {head['log_id']}")
        else:
            with args.log.open(encoding="utf-8") as log:
                for line in log:
                    event = parse(line)
                    if args.command == "export":
                        print(canonical(event).decode("ascii"))
                    else:
                        print("{seq:>6} {ts} {agent:>10} {decision:>7} {tool} {reason}".format(**event))
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        print(f"Audit verification failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

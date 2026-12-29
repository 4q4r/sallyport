#!/usr/bin/env -S uv run --quiet --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["pywinrm>=0.5"]
# ///
"""WinRM control plane for the disposable W14 Windows guest.

The guest exposes WinRM (HTTP basic auth, AllowUnencrypted) on 127.0.0.1:5985
only because compose publishes that port on loopback. Session 0 has no desktop,
so this client is used only for identity, service state, task triggers and log
reads; anything desktop/WTS-related goes through the SallyportRunner job
protocol (smoke.sh job).

Each command invocation appends at least one JSON evidence file. cmd, ps,
task-run and verify-guest records carry the exact request (the command or
script), the return code and raw stdout/stderr; a wait records the attempt
history instead — each attempt's return code and raw output when the probe
answered, or its tcp/error marker when it did not. A wait whose probe is
still blocked at the timeout appends the blocked attempt as its own record
before the timeout record; that record carries the attempt number, the
timeout, the blocked marker and the history, but no request, return code or
stdout. Credentials are read from credentials.env and are never printed.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

import winrm

ROOT = Path(os.environ.get("SALLYPORT_SMOKE_ROOT", "/home/whoami/.cache/sallyport-w14-vm-host"))
EVIDENCE = ROOT / "evidence"
ENDPOINT = "http://127.0.0.1:5985/wsman"


def credentials() -> tuple[str, str]:
    values: dict[str, str] = {}
    for line in (ROOT / "credentials.env").read_text().splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    return values["USERNAME"], values["PASSWORD"]


def session() -> winrm.Session:
    user, password = credentials()
    return winrm.Session(
        ENDPOINT,
        auth=(user, password),
        transport="basic",
        operation_timeout_sec=60,
        read_timeout_sec=120,
    )


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def next_index() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    used = []
    for path in EVIDENCE.glob("[0-9][0-9]-*.json"):
        try:
            used.append(int(path.name.split("-", 1)[0]))
        except ValueError:
            pass
    return (max(used) + 1) if used else 1


def record(name: str, payload: dict) -> Path:
    path = EVIDENCE / f"{next_index():02d}-{name}-{utcnow()}.json"
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(path)
    return path


def result_payload(result: winrm.Response) -> dict:
    return {
        "status_code": result.status_code,
        "stdout": result.std_out.decode("utf-8", "replace"),
        "stderr": result.std_err.decode("utf-8", "replace"),
        "stdout_base64": base64.b64encode(result.std_out).decode("ascii"),
        "stderr_base64": base64.b64encode(result.std_err).decode("ascii"),
    }


def run_cmd(text: str, label: str | None = None) -> dict:
    payload = {"time": dt.datetime.now(dt.timezone.utc).isoformat(), "kind": "cmd", "command": text}
    try:
        payload.update(result_payload(session().run_cmd("cmd.exe", ["/d", "/c", text])))
    except Exception as exc:  # noqa: BLE001 - the failure is the evidence
        payload.update({"error": f"{type(exc).__name__}: {exc}"})
        raise
    finally:
        record(label or "winrm-cmd", payload)
    return payload


def run_ps(script: str, label: str | None = None) -> dict:
    payload = {"time": dt.datetime.now(dt.timezone.utc).isoformat(), "kind": "ps", "script": script}
    try:
        payload.update(result_payload(session().run_ps(script)))
    except Exception as exc:  # noqa: BLE001
        payload.update({"error": f"{type(exc).__name__}: {exc}"})
        raise
    finally:
        record(label or "winrm-ps", payload)
    return payload


def command_cmd(args: argparse.Namespace) -> int:
    payload = run_cmd(args.text)
    sys.stdout.write(payload.get("stdout", ""))
    sys.stderr.write(payload.get("stderr", ""))
    return 0 if payload.get("status_code", 1) == 0 else 1


def command_ps(args: argparse.Namespace) -> int:
    payload = run_ps(args.text)
    sys.stdout.write(payload.get("stdout", ""))
    sys.stderr.write(payload.get("stderr", ""))
    return 0 if payload.get("status_code", 1) == 0 else 1


def command_task_run(args: argparse.Namespace) -> int:
    payload = run_cmd(f"schtasks /run /tn {args.name}", label="winrm-task-run")
    if payload.get("status_code", 1) != 0 or "SUCCESS" not in payload.get("stdout", "").upper():
        sys.stderr.write(payload.get("stdout", "") + payload.get("stderr", ""))
        return 1
    print(payload["stdout"].strip())
    return 0


def tcp_open(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_winrm(outcome: dict) -> None:
    """Run one readiness attempt in a worker thread; evidence stays on the main thread."""
    try:
        if not tcp_open("127.0.0.1", 5985):
            outcome["tcp"] = "closed"
            return
        result = session().run_cmd("cmd.exe", ["/d", "/c", "ver"])
    except Exception as exc:  # noqa: BLE001 - transient before the profile is ready
        outcome["error"] = f"{type(exc).__name__}: {exc}"
        return
    outcome.update(result_payload(result))


def command_wait(args: argparse.Namespace) -> int:
    deadline = time.monotonic() + args.timeout
    attempt = 0
    history = []
    while time.monotonic() < deadline:
        attempt += 1
        outcome: dict = {}
        worker = threading.Thread(target=probe_winrm, args=(outcome,), daemon=True)
        worker.start()
        worker.join(max(0.0, deadline - time.monotonic()))
        if worker.is_alive():
            # A WinRM call can block indefinitely; abandon it instead of letting
            # it stretch the timeout. Only the main thread writes evidence.
            history.append({"attempt": attempt, "blocked_at_expiry": True})
            record(
                "winrm-wait-attempt",
                {
                    "attempt": attempt,
                    "timeout": args.timeout,
                    "blocked_at_expiry": True,
                    "history": history[-20:],
                },
            )
            break
        history.append({"attempt": attempt, **(outcome or {"error": "probe produced no result"})})
        if outcome.get("status_code") == 0:
            record("winrm-ready", {"attempts": attempt, "history": history[-5:]})
            print(outcome["stdout"].strip())
            return 0
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(15.0, remaining))
    record("winrm-timeout", {"attempts": attempt, "history": history[-20:]})
    sys.stderr.write(f"WinRM not ready after {args.timeout}s ({attempt} attempts)\n")
    return 1


VERIFY_SCRIPT = r"""
$ErrorActionPreference = 'Continue'
'== ver =='
cmd /d /c ver
'== whoami =='
whoami
'== session =='
query session
'== os =='
Get-CimInstance Win32_OperatingSystem | Select-Object Caption,BuildNumber,OSArchitecture,Version | Format-List
'== processor =='
Get-CimInstance Win32_Processor | Select-Object Name,Architecture,NumberOfLogicalProcessors | Format-List
'== rdp =='
(Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
'== task =='
schtasks /query /tn SallyportRunner /fo LIST /v
'== setup marker =='
Test-Path C:\OEM\setup.done
Get-Content C:\OEM\setup.done -ErrorAction SilentlyContinue
'== setup log tail =='
if (Test-Path 'C:\OEM\setup.log') { Get-Content 'C:\OEM\setup.log' -Tail 40 } else { 'setup.log absent (repair path)' }
'verify_done=1'
"""


def command_verify(args: argparse.Namespace) -> int:
    payload = run_ps(VERIFY_SCRIPT, label="guest-verify")
    sys.stdout.write(payload.get("stdout", ""))
    sys.stderr.write(payload.get("stderr", ""))
    return 0 if payload.get("status_code", 1) == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    wait = sub.add_parser("wait", help="poll WinRM until it answers")
    wait.add_argument("--timeout", type=int, default=14400)
    wait.set_defaults(func=command_wait)

    cmd = sub.add_parser("cmd", help="run one command line through cmd.exe")
    cmd.add_argument("text")
    cmd.set_defaults(func=command_cmd)

    ps = sub.add_parser("ps", help="run one PowerShell script")
    ps.add_argument("text")
    ps.set_defaults(func=command_ps)

    task = sub.add_parser("task-run", help="trigger a scheduled task")
    task.add_argument("name")
    task.set_defaults(func=command_task_run)

    verify = sub.add_parser("verify-guest", help="identity, session, task and setup state")
    verify.set_defaults(func=command_verify)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

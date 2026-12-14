#!/usr/bin/env python3
"""Minimal MCP stdio client for the W14 Windows smoke.

It launches the built `sallyport serve -transport stdio -config ...`, performs
the MCP initialize handshake, then executes a JSON scenario of tool calls. Every
request, response and elapsed time is written to a ledger; image blocks are
saved as PNG files (semantic interpretation is a separate Z.AI Vision call) and
paged results are reassembled into a file.

Scenario format:

    {
      "steps": [
        {"name": "connect", "tool": "rdp_connect", "arguments": {"target_id": "win"}},
        {"name": "snapshot", "tool": "rdp_snapshot", "arguments": {"connection_id": "@connect"},
         "save_images": "20-snapshot"},
        {"name": "read", "tool": "rdp_file_read",
         "arguments": {"connection_id": "@connect", "path": "C:/W14/fixture.bin"}},
        {"paginate": {"from": "read", "page_bytes": 65536, "max_pages": 512,
                      "output": "fixture-readback.bin"}}
      ]
    }

`@step` (or `@step.field`) is replaced by the structured result of that step.
`expect` is "ok" (default), "error" or "any". A numeric path element indexes a
list, so `@status.streams.0.initial_cursor` is the first stream's cursor.
`wait_operation` polls `rdp_operation_status` for `operation_id` until a
terminal state; `expect_state` asserts the final state and the final operation
info is stored under the step name. `assert` on a call step compares top-level
structured fields with expected values.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import queue
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

PROTOCOL_VERSION = "2026-07-28"


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


class Client:
    def __init__(self, binary: str, config: str, evidence: Path, name: str) -> None:
        self.evidence = evidence
        self.name = name
        self.stderr_path = evidence / f"{name}.stderr.log"
        self.raw_path = evidence / f"{name}.frames.log"
        self._stderr_file = open(self.stderr_path, "wb")
        self._raw_file = open(self.raw_path, "w", encoding="utf-8")
        self.proc = subprocess.Popen(
            [binary, "serve", "-transport", "stdio", "-config", config],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        self._lines: queue.Queue[bytes | None] = queue.Queue()
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()
        self._id = 0

    def _pump_stdout(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def _pump_stderr(self) -> None:
        assert self.proc.stderr is not None
        for chunk in iter(lambda: self.proc.stderr.read(4096), b""):
            self._stderr_file.write(chunk)
            self._stderr_file.flush()

    def send(self, method: str, params: dict | None, notify: bool = False) -> int | None:
        message: dict = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        request_id = None
        if not notify:
            self._id += 1
            request_id = self._id
            message["id"] = request_id
        line = json.dumps(message, separators=(",", ":"))
        self._raw_file.write(f"> {line}\n")
        self._raw_file.flush()
        assert self.proc.stdin is not None
        self.proc.stdin.write(line.encode() + b"\n")
        self.proc.stdin.flush()
        return request_id

    def wait(self, timeout: float) -> dict | None:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"no response within {timeout}s")
            try:
                line = self._lines.get(timeout=remaining)
            except queue.Empty:
                raise TimeoutError(f"no response within {timeout}s") from None
            if line is None:
                raise EOFError("server closed stdout")
            text = line.decode("utf-8", "replace").strip()
            if not text:
                continue
            self._raw_file.write(f"< {text}\n")
            self._raw_file.flush()
            return json.loads(text)

    def call(self, method: str, params: dict | None, timeout: float) -> dict:
        request_id = self.send(method, params)
        deadline = time.monotonic() + timeout
        while True:
            response = self.wait(max(1.0, deadline - time.monotonic()))
            if response is None:
                continue
            if response.get("id") == request_id:
                return response

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(self.proc.pid, signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait(timeout=5)
        self._stderr_file.close()
        self._raw_file.close()


def structured(response: dict) -> dict:
    result = response.get("result") or {}
    value = result.get("structuredContent")
    if isinstance(value, dict):
        return value
    for block in result.get("content") or []:
        if block.get("type") == "text":
            try:
                parsed = json.loads(block.get("text", ""))
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                return parsed
    return {}


def resolve(value, results: dict):
    if isinstance(value, str) and value.startswith("@"):
        path = value[1:].split(".")
        base = results.get(path[0], {})
        for key in path[1:]:
            if isinstance(base, dict):
                base = base.get(key)
            elif isinstance(base, list) and key.isdigit():
                index = int(key)
                base = base[index] if index < len(base) else None
            else:
                return None
        return base
    if isinstance(value, dict):
        return {k: resolve(v, results) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve(v, results) for v in value]
    return value


def is_error(response: dict) -> bool:
    if "error" in response:
        return True
    result = response.get("result") or {}
    return bool(result.get("isError"))


def save_images(response: dict, prefix: str, evidence: Path, ledger_step: dict) -> None:
    result = response.get("result") or {}
    saved = []
    for index, block in enumerate(result.get("content") or []):
        if block.get("type") != "image":
            continue
        raw = base64.b64decode(block.get("data", ""))
        mime = block.get("mimeType") or "image/png"
        suffix = {"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp"}.get(mime, ".bin")
        path = evidence / f"{prefix}-img{index}{suffix}"
        path.write_bytes(raw)
        saved.append({"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
    ledger_step["images"] = saved


def paginate(client: Client, spec: dict, results: dict, evidence: Path, ledger_step: dict) -> dict:
    source = results.get(spec["from"], {})
    ref = source.get("ref")
    streams = source.get("streams") or []
    if not ref or not streams:
        raise RuntimeError(f"step {spec['from']} returned no paged result: {sorted(source)}")
    cursor = streams[0].get("initial_cursor")
    page_bytes = int(spec.get("page_bytes", 65536))
    output = evidence / spec.get("output", f"{spec['from']}-pages.bin")
    digest = hashlib.sha256()
    total = 0
    pages = []
    with open(output, "wb") as handle:
        for _ in range(int(spec.get("max_pages", 512))):
            request = {"result_ref": ref, "cursor": cursor, "page_bytes": page_bytes}
            response = client.call("tools/call", {"name": "rdp_output_read", "arguments": request}, spec.get("timeout", 120))
            if is_error(response):
                pages.append({"error": response})
                break
            page = structured(response)
            data = page.get("data")
            if isinstance(data, str):
                chunk = base64.b64decode(data)
            elif isinstance(data, list):
                chunk = bytes(data)
            else:
                chunk = b""
            handle.write(chunk)
            digest.update(chunk)
            total += len(chunk)
            pages.append({"offset": page.get("offset"), "bytes": len(chunk), "eof": page.get("eof")})
            if page.get("eof"):
                break
            cursor = page.get("next_cursor")
            if not cursor:
                break
    ledger_step.update({"output": str(output), "bytes": total, "sha256": digest.hexdigest(), "pages": pages})
    return {"path": str(output), "bytes": total, "sha256": digest.hexdigest()}


TERMINAL_OPERATION_STATES = ("completed", "failed", "cancelled")


def wait_operation(client: Client, step: dict, results: dict) -> tuple[dict, bool]:
    spec = step["wait_operation"]
    name = step["name"]
    operation_id = resolve(spec.get("operation_id"), results)
    began = time.monotonic()
    timeout = float(spec.get("timeout", 240))
    interval = float(spec.get("interval", 5))
    entry: dict = {
        "kind": "wait_operation",
        "name": name,
        "operation_id": operation_id,
        "started": now(),
        "polls": [],
    }
    if not isinstance(operation_id, str) or not operation_id:
        entry["expectation_failed"] = "wait_operation has no operation id"
        return entry, False
    while True:
        response = client.call(
            "tools/call",
            {"name": "rdp_operation_status", "arguments": {"operation_id": operation_id}},
            float(spec.get("poll_timeout", 60)),
        )
        info = structured(response)
        failed = is_error(response)
        entry["polls"].append(
            {
                "elapsed_seconds": round(time.monotonic() - began, 3),
                "error": failed,
                "state": info.get("state"),
                "fault": info.get("fault"),
                "result_ref": (info.get("result") or {}).get("ref", ""),
            }
        )
        if failed:
            entry["elapsed_seconds"] = round(time.monotonic() - began, 3)
            entry["response"] = response
            entry["expectation_failed"] = "operation status returned an error"
            return entry, False
        if info.get("state") in TERMINAL_OPERATION_STATES:
            entry["elapsed_seconds"] = round(time.monotonic() - began, 3)
            entry["response"] = response
            entry["result"] = info
            results[name] = info
            expected = spec.get("expect_state")
            if expected is not None and info.get("state") != expected:
                entry["expectation_failed"] = f"operation state {info.get('state')!r}, expected {expected!r}"
                return entry, False
            return entry, True
        remaining = began + timeout - time.monotonic()
        if remaining <= 0:
            entry["elapsed_seconds"] = round(time.monotonic() - began, 3)
            entry["response"] = response
            entry["expectation_failed"] = (
                f"operation did not reach a terminal state within {spec.get('timeout', 240)}s"
            )
            return entry, False
        time.sleep(min(interval, remaining))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--scenario", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args()

    evidence = Path(args.evidence)
    evidence.mkdir(parents=True, exist_ok=True)
    scenario = json.loads(Path(args.scenario).read_text())
    ledger: dict = {"name": args.name, "started": now(), "binary": args.bin, "config": args.config, "steps": []}
    client = Client(args.bin, args.config, evidence, args.name)
    results: dict = {}
    status = 0
    try:
        init = client.call(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "w14-windows-smoke", "version": "1"},
            },
            args.timeout,
        )
        ledger["initialize"] = init
        client.send("notifications/initialized", None, notify=True)
        for step in scenario["steps"]:
            if "host" in step:
                entry = {"kind": "host", "command": step["host"], "started": now()}
                began = time.monotonic()
                proc = subprocess.run(
                    ["/bin/sh", "-c", step["host"]],
                    capture_output=True,
                    text=True,
                    timeout=float(step.get("host_timeout", 300)),
                )
                entry["rc"] = proc.returncode
                entry["stdout"] = proc.stdout[-4000:]
                entry["stderr"] = proc.stderr[-4000:]
                entry["elapsed_seconds"] = round(time.monotonic() - began, 3)
                if step.get("sleep"):
                    time.sleep(float(step["sleep"]))
                if proc.returncode != 0 and step.get("stop_on_error", True):
                    ledger["steps"].append(entry)
                    status = 1
                    break
                ledger["steps"].append(entry)
                continue
            if "wait_operation" in step:
                entry, ok = wait_operation(client, step, results)
                ledger["steps"].append(entry)
                if not ok:
                    status = 1
                    break
                continue
            if "paginate" in step:
                entry = {"kind": "paginate", "started": now()}
                entry["result"] = paginate(client, step["paginate"], results, evidence, entry)
            else:
                name = step["name"]
                tool = step["tool"]
                arguments = resolve(step.get("arguments", {}), results)
                timeout = float(step.get("timeout", args.timeout))
                entry = {"kind": "call", "name": name, "tool": tool, "arguments": arguments, "started": now()}
                began = time.monotonic()
                response = client.call("tools/call", {"name": tool, "arguments": arguments}, timeout)
                entry["elapsed_seconds"] = round(time.monotonic() - began, 3)
                entry["response"] = response
                failed = is_error(response)
                entry["error"] = failed
                results[name] = structured(response)
                if step.get("save_images"):
                    save_images(response, f"{args.name}-{step['save_images']}", evidence, entry)
                expectation = step.get("expect", "ok")
                if (expectation == "ok" and failed) or (expectation == "error" and not failed):
                    entry["expectation_failed"] = expectation
                    status = 1
                    ledger["steps"].append(entry)
                    break
                assertions = step.get("assert")
                if assertions:
                    mismatched = {
                        key: {"expected": value, "actual": results[name].get(key)}
                        for key, value in assertions.items()
                        if results[name].get(key) != value
                    }
                    if mismatched:
                        entry["expectation_failed"] = {"assert": mismatched}
                        status = 1
                        ledger["steps"].append(entry)
                        break
                if failed and step.get("stop_on_error", True):
                    ledger["steps"].append(entry)
                    break
            ledger["steps"].append(entry)
    except Exception as exc:  # noqa: BLE001 - the failure is the evidence
        ledger["failure"] = f"{type(exc).__name__}: {exc}"
        status = 1
    finally:
        client.close()
        ledger["finished"] = now()
        ledger["exit_code"] = status
        path = evidence / f"{args.name}.ledger.json"
        path.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n")
        print(path)
    return status


if __name__ == "__main__":
    raise SystemExit(main())

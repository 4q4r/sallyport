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
info is stored under the step name. `assert` on a call step compares structured
fields with expected values; a dotted key such as `streams.0.accepted_bytes`
walks the result.

`live_drain` consumes one managed result while its operation is still running.
It takes the result reference the `rdp_file_read` reply published at transfer
start, waits for `rdp_output_status` to declare the first stream, then reads
pages from `streams[0].initial_cursor`. A not-yet-produced page comes back as
the canonical retryable `page_not_ready` fault and is retried on the SAME
cursor; every returned page advances `next_cursor` until the terminal page.
The step records the operation and result state probed before every page and
fails when the early reference is empty or when no page was read while the
operation was still running:

    {"name": "drain", "live_drain": {
      "from": "read", "page_bytes": 65536, "max_pages": 512,
      "output": "read-pages.b64", "timeout": 240,
      "expect_decoded_bytes": 8388608,
      "expect_decoded_sha256": "<sha256 of the decoded fixture>"}}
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


def lookup(base, keys):
    for key in keys:
        if isinstance(base, dict):
            base = base.get(key)
        elif isinstance(base, list) and key.isdigit():
            index = int(key)
            base = base[index] if index < len(base) else None
        else:
            return None
    return base


def resolve(value, results: dict):
    if isinstance(value, str) and value.startswith("@"):
        path = value[1:].split(".")
        return lookup(results.get(path[0], {}), path[1:])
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


LIVE_OPERATION_STATES = ("running", "receiving")


def live_drain(client: Client, spec: dict, results: dict, evidence: Path, name: str) -> tuple[dict, bool]:
    entry: dict = {"kind": "live_drain", "name": name, "started": now()}
    began = time.monotonic()
    source = results.get(spec.get("from", ""), {})
    operation = source.get("operation") or {}
    early = operation.get("result") or {}
    ref = early.get("ref")
    operation_id = operation.get("id")
    entry["early_result_ref"] = ref
    entry["early_operation_state"] = operation.get("state")
    entry["early_result_state"] = early.get("state")
    entry["operation_id"] = operation_id
    if not isinstance(ref, str) or not ref:
        entry["expectation_failed"] = "the managed reply exposed no early result reference"
        return entry, False
    if not isinstance(operation_id, str) or not operation_id:
        entry["expectation_failed"] = "the managed reply exposed no operation id"
        return entry, False

    status_call_timeout = float(spec.get("status_call_timeout", 60))
    status_timeout = float(spec.get("status_timeout", 60))
    status_interval = float(spec.get("status_interval", 0.05))
    retry_interval = float(spec.get("retry_interval", 0.05))
    page_timeout = float(spec.get("page_timeout", 120))
    timeout = float(spec.get("timeout", 240))
    page_bytes = int(spec.get("page_bytes", 65536))
    max_pages = int(spec.get("max_pages", 512))
    retry_sample_limit = int(spec.get("retry_sample_limit", 50))

    status = None
    status_attempts = 0
    while True:
        status_attempts += 1
        response = client.call(
            "tools/call", {"name": "rdp_output_status", "arguments": {"result_ref": ref}}, status_call_timeout
        )
        if is_error(response):
            entry["expectation_failed"] = {"result_status": structured(response)}
            return entry, False
        status = structured(response)
        if status.get("streams"):
            break
        if status.get("state") in ("failed", "cancelled", "expired"):
            entry["expectation_failed"] = (
                f"result state {status.get('state')!r} before the first stream was declared"
            )
            return entry, False
        if time.monotonic() - began > status_timeout:
            entry["expectation_failed"] = f"the result declared no first stream within {status_timeout}s"
            return entry, False
        time.sleep(status_interval)

    stream = status["streams"][0]
    cursor = stream.get("initial_cursor")
    entry["status_attempts"] = status_attempts
    entry["status_state"] = status.get("state")
    entry["status_integrity"] = status.get("integrity")
    entry["initial_cursor"] = cursor
    entry["accepted_bytes_at_start"] = stream.get("accepted_bytes")
    entry["available_bytes_at_start"] = stream.get("available_bytes")
    if not isinstance(cursor, str) or not cursor:
        entry["expectation_failed"] = "the result stream exposed no initial cursor"
        return entry, False

    output = evidence / spec.get("output", f"{name}-pages.b64")
    pages: list[dict] = []
    retry_samples: list[dict] = []
    retried_cursors: set[str] = set()
    chunks: list[bytes] = []
    page_not_ready = 0
    live_page_reads = 0
    first_page_state = None
    last_page = None
    with open(output, "wb") as handle:
        while last_page is None:
            if len(pages) >= max_pages:
                entry["expectation_failed"] = (
                    f"the stream did not reach a terminal page within {max_pages} pages"
                )
                break
            probe_state = None
            probe_result_state = None
            probe = client.call(
                "tools/call",
                {"name": "rdp_operation_status", "arguments": {"operation_id": operation_id}},
                status_call_timeout,
            )
            if is_error(probe):
                probe_fault = structured(probe)
            else:
                probe_fault = None
                info = structured(probe)
                probe_state = info.get("state")
                probe_result_state = (info.get("result") or {}).get("state")
            if first_page_state is None:
                first_page_state = {
                    "cursor": cursor,
                    "operation_state": probe_state,
                    "result_state": probe_result_state,
                    "probe_fault": probe_fault,
                }
            response = client.call(
                "tools/call",
                {
                    "name": "rdp_output_read",
                    "arguments": {"result_ref": ref, "cursor": cursor, "page_bytes": page_bytes},
                },
                page_timeout,
            )
            if is_error(response):
                fault = structured(response)
                if fault.get("code") == "page_not_ready":
                    page_not_ready += 1
                    retried_cursors.add(cursor)
                    if len(retry_samples) < retry_sample_limit:
                        retry_samples.append(
                            {
                                "cursor": cursor,
                                "operation_state": probe_state,
                                "result_state": probe_result_state,
                                "elapsed_seconds": round(time.monotonic() - began, 3),
                                "ack": fault.get("ack"),
                            }
                        )
                    if time.monotonic() - began > timeout:
                        entry["expectation_failed"] = (
                            f"no page became available within {timeout}s after "
                            f"{page_not_ready} page_not_ready retries"
                        )
                        break
                    time.sleep(retry_interval)
                    continue
                entry["expectation_failed"] = {
                    "page_read": fault,
                    "cursor": cursor,
                    "operation_state": probe_state,
                    "result_state": probe_result_state,
                }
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
            handle.flush()
            chunks.append(chunk)
            if probe_state in LIVE_OPERATION_STATES or probe_result_state in LIVE_OPERATION_STATES:
                live_page_reads += 1
            pages.append(
                {
                    "page": len(pages) + 1,
                    "cursor": cursor,
                    "offset": page.get("offset"),
                    "bytes": len(chunk),
                    "eof": page.get("eof"),
                    "integrity": page.get("integrity"),
                    "operation_state": probe_state,
                    "result_state": probe_result_state,
                    "elapsed_seconds": round(time.monotonic() - began, 3),
                }
            )
            if page.get("eof"):
                last_page = page
                break
            cursor = page.get("next_cursor")
            if not isinstance(cursor, str) or not cursor:
                entry["expectation_failed"] = "a non-terminal page exposed no next cursor"
                break
            if time.monotonic() - began > timeout:
                entry["expectation_failed"] = f"the stream did not reach a terminal page within {timeout}s"
                break
            page_interval = float(spec.get("page_interval", 0))
            if page_interval > 0:
                time.sleep(page_interval)

    joined = b"".join(chunks)
    entry.update(
        {
            "output": str(output),
            "pages_read": len(pages),
            "page_not_ready_retries": page_not_ready,
            "retried_cursors": sorted(retried_cursors),
            "retry_samples": retry_samples,
            "first_page_state": first_page_state,
            "live_page_reads": live_page_reads,
            "bytes": len(joined),
            "sha256": hashlib.sha256(joined).hexdigest(),
            "pages": pages,
        }
    )
    if pages:
        entry["first_page_was_retried"] = pages[0]["cursor"] in retried_cursors
    if last_page is not None:
        entry["last_page"] = {
            "offset": last_page.get("offset"),
            "bytes": len(chunks[-1]) if chunks else 0,
            "eof": last_page.get("eof"),
            "integrity": last_page.get("integrity"),
        }
    if entry.get("expectation_failed"):
        return entry, False
    if last_page is None:
        entry["expectation_failed"] = "the stream ended without a terminal page"
        return entry, False
    try:
        decoded = base64.b64decode(joined, validate=True)
        decode_error = None
    except Exception as exc:  # noqa: BLE001 - the failure is the evidence
        decode_error = f"{type(exc).__name__}: {exc}"
        decoded = b""
    if decode_error is not None:
        entry["expectation_failed"] = f"the joined page data is not canonical base64: {decode_error}"
        return entry, False
    entry["decoded_bytes"] = len(decoded)
    entry["decoded_sha256"] = hashlib.sha256(decoded).hexdigest()
    expected_bytes = spec.get("expect_decoded_bytes")
    if expected_bytes is not None and len(decoded) != int(expected_bytes):
        entry["expectation_failed"] = f"decoded {len(decoded)} bytes, expected {expected_bytes}"
        return entry, False
    expected_sha = spec.get("expect_decoded_sha256")
    if expected_sha is not None and entry["decoded_sha256"] != expected_sha:
        entry["expectation_failed"] = f"decoded sha256 {entry['decoded_sha256']}, expected {expected_sha}"
        return entry, False
    if live_page_reads == 0:
        entry["expectation_failed"] = (
            "no page was read while the operation was still running: the live-drain proof did not engage"
        )
        return entry, False
    return entry, True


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
            if "live_drain" in step:
                entry, ok = live_drain(client, step["live_drain"], results, evidence, step["name"])
                results[step["name"]] = entry
                ledger["steps"].append(entry)
                if not ok:
                    status = 1
                    break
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
                        key: {
                            "expected": value,
                            "actual": lookup(results[name], key.split(".")),
                        }
                        for key, value in assertions.items()
                        if lookup(results[name], key.split(".")) != value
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

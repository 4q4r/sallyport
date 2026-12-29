#!/usr/bin/env python3
"""Regression test for the ctl.py wait bound.

The wait timeout is a wall-clock bound: a WinRM call that blocks must not
stretch it. The test loads ctl.py, replaces ``session`` with a fake whose
``run_cmd`` blocks on an Event and forces ``tcp_open`` open, so no guest,
WinRM endpoint, network or Docker is involved.

    python3 scripts/smoke/test_ctl.py
"""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path

CTL = Path(__file__).with_name("ctl.py")
# The bound only exists so a pre-fix run terminates and the red-before
# demonstration stays finite; the fixed wait abandons the blocked probe at the
# deadline and never waits for this bound.
BLOCK_BOUND_SEC = 8.0
TIMEOUT_SEC = 1


def load_ctl(root: Path):
    try:
        import winrm  # noqa: F401
    except ModuleNotFoundError:
        stub = types.ModuleType("winrm")
        stub.Session = object
        stub.Response = object
        sys.modules["winrm"] = stub
    spec = importlib.util.spec_from_file_location("sallyport_smoke_ctl", CTL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ROOT = root
    module.EVIDENCE = root / "evidence"
    return module


class FakeResponse:
    status_code = 0
    std_out = b"Microsoft Windows [Version 10.0.26100.1]\r\n"
    std_err = b""


class BlockingSession:
    def __init__(self, release: threading.Event) -> None:
        self.release = release

    def run_cmd(self, *args):
        if not self.release.wait(BLOCK_BOUND_SEC):
            raise TimeoutError("fake WinRM call blocked past the test bound")
        return FakeResponse()


class WaitBoundTest(unittest.TestCase):
    def test_timeout_bounds_a_blocked_winrm_call(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctl = load_ctl(Path(tmp))
            release = threading.Event()
            ctl.session = lambda: BlockingSession(release)
            ctl.tcp_open = lambda host, port, timeout=2.0: True
            started = time.monotonic()
            try:
                code = ctl.command_wait(types.SimpleNamespace(timeout=TIMEOUT_SEC))
            finally:
                release.set()
            elapsed = time.monotonic() - started

            self.assertEqual(code, 1)
            self.assertLess(elapsed, 5.0, f"wait returned after {elapsed:.1f}s")

            evidence = sorted((Path(tmp) / "evidence").glob("*.json"))
            names = [path.name for path in evidence]
            timeouts = [path for path in evidence if "winrm-timeout" in path.name]
            attempts = [path for path in evidence if "winrm-wait-attempt" in path.name]
            self.assertEqual(len(timeouts), 1, names)
            self.assertEqual(len(attempts), 1, names)
            self.assertEqual([path for path in evidence if "winrm-ready" in path.name], [], names)

            timeout = json.loads(timeouts[0].read_text())
            self.assertGreaterEqual(timeout["attempts"], 1)
            self.assertTrue(timeout["history"][-1]["blocked_at_expiry"])

            attempt = json.loads(attempts[0].read_text())
            self.assertEqual(attempt["attempt"], timeout["attempts"])
            self.assertTrue(attempt["blocked_at_expiry"])


class VerifyScriptTest(unittest.TestCase):
    def test_verify_reports_an_absent_setup_log_without_failing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ctl = load_ctl(Path(tmp))
            script = ctl.VERIFY_SCRIPT
            self.assertIn("if (Test-Path 'C:\\OEM\\setup.log')", script)
            self.assertIn("'setup.log absent (repair path)'", script)
            self.assertTrue(script.rstrip().endswith("'verify_done=1'"), script)


if __name__ == "__main__":
    unittest.main()

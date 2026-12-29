"""Recheck a recorded lab run and ensure common evidence failures are rejected."""

import ipaddress
import os
import unittest
from pathlib import Path
from unittest.mock import patch

import verify_missing
from verify import capture, load


@unittest.skipUnless(os.getenv("TL_MISSING_EVIDENCE"), "provide a completed two-host run")
class RecordedRun(unittest.TestCase):
    def setUp(self):
        self.folder = Path(os.environ["TL_MISSING_EVIDENCE"])
        self.peer = ipaddress.IPv4Address(os.environ["TL_LAN_PEER"])

    def evaluate(self):
        return verify_missing.evaluate(self.folder, self.peer)

    def test_recording(self):
        self.assertGreaterEqual(self.evaluate()["stopped_seconds"], 14.9)

    def test_wrong_peer(self):
        self.peer = ipaddress.IPv4Address("192.0.2.1")
        with self.assertRaisesRegex(ValueError, "unexpected source"):
            self.evaluate()

    def test_single_syn(self):
        def altered(*args, **kwargs):
            meta, rows = capture(*args, **kwargs)
            server = load(self.folder / "server.jsonl")
            stamp = next(
                r["time"] for r in server if r.get("run", "").startswith("mark-") and r["seq"] == 2
            )
            return meta, rows + [(stamp, 6, 43440)]

        with (
            patch.object(verify_missing, "capture", altered),
            self.assertRaisesRegex(ValueError, "tcp packet during denial"),
        ):
            self.evaluate()

    def test_no_quic_control(self):
        def altered(path):
            rows = load(path)
            if path.name == "server.jsonl":
                rows = [r for r in rows if r.get("port") != 43445]
            return rows

        with (
            patch.object(verify_missing, "load", altered),
            self.assertRaisesRegex(ValueError, "quic fresh control"),
        ):
            self.evaluate()

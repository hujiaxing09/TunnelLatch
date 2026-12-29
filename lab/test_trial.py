"""Trial startup and capture scope checks. No network, service or Npcap needed."""

import hashlib
import ipaddress
import json
import struct
import tempfile
import unittest
import uuid
from pathlib import Path

from trial import preflight
from verify import capture


class Preflight(unittest.TestCase):
    def setUp(self):
        self.tunnel, self.nic = uuid.uuid4(), uuid.uuid4()
        self.policy = {
            "enabled": True,
            "paths": ["Probe.exe"],
            "interface": {"guid": str(self.tunnel)},
        }

    def check(self, *devices):
        preflight(self.policy, Path("Probe.exe"), Path("Control.exe"), devices)

    def test_only_the_probe_image(self):
        self.check(self.nic)
        self.policy["paths"].append("Control.exe")
        with self.assertRaisesRegex(ValueError, "alone"):
            self.check(self.nic)

    def test_other_nics_only(self):
        for group in ((), (self.nic, self.nic), (self.nic, self.tunnel)):
            with self.assertRaises(ValueError):
                self.check(*group)

    def test_disabled(self):
        self.policy["enabled"] = False
        with self.assertRaises(ValueError):
            self.check(self.nic)

    def test_pending_restart(self):
        self.policy["waiting"] = [0]
        with self.assertRaisesRegex(ValueError, "old instances"):
            self.check(self.nic)


class Capture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "nic.pcap"
        self.host = ipaddress.ip_address("192.0.2.1")
        self.link = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)
        header = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            28,
            1,
            0,
            64,
            17,
            0,
            ipaddress.ip_address("10.0.0.1").packed,
            self.host.packed,
        )
        packet = header + struct.pack("!HHHH", 50444, 43444, 8, 0)
        data = self.link + struct.pack("<IIII", 5, 0, len(packet), len(packet)) + packet
        self.path.write_bytes(data)
        self.meta = {
            "host": str(self.host),
            "base": 43440,
            "packets": 1,
            "start": 1,
            "end": 10,
            "dropped": 0,
            "if_dropped": 0,
            "sha256": hashlib.sha256(data).hexdigest(),
            "filter": "dst host 192.0.2.1 and (tcp or udp) and dst portrange 43440-43445",
        }

    def check(self, **changes):
        self.path.with_suffix(".json").write_text(
            json.dumps(dict(self.meta, **changes)), encoding="utf-8"
        )
        return capture(self.path, self.host, 43440)[1]

    def test_positive_control(self):
        self.assertEqual(self.check(), [(5, 17, 43444)])

    def test_bad_metadata(self):
        for change in (
            {"dropped": 1},
            {"if_dropped": 1},
            {"filter": "udp"},
            {"start": 6},
            {"end": 4},
            {"sha256": "wrong"},
            {"packets": 2},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(**change)

    def test_truncated_capture(self):
        data = self.path.read_bytes()[:-1]
        self.path.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "truncated"):
            self.check(sha256=hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    unittest.main()

"""Synthetic captures for online IPv4 observation, independent of Npcap."""

import hashlib
import ipaddress
import struct
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace

from interface_probe import inspect


class Online(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.args = SimpleNamespace(
            output=Path(tmp.name),
            tunnel=uuid.uuid4(),
            physical=uuid.uuid4(),
            address=ipaddress.ip_address("192.0.2.40"),
            control=ipaddress.ip_address("192.168.1.10"),
            base=42000,
        )
        self.pin = ("61", "10.0.0.1")
        self.log = [
            {
                "event": "start",
                "time": 2,
                "pin": list(self.pin),
                "port": 42000,
                "peer": [str(self.args.address), 443],
            },
            {"event": "response", "status": 200},
            {"event": "finished", "time": 8},
        ]
        self.controls = [
            (t, p, self.args.control, port, 22 if p == 6 else 43444)
            for t, port in ((1, 42095), (9, 42096))
            for p in (6, 17)
        ]
        self.tunnel = [
            (4, 6, self.args.address, 42000, 443),
            (6, 17, self.args.address, 42001, 443),
        ]

    def capture(self, name, link, rows):
        path = self.args.output / (name + ".pcap")
        with path.open("wb") as f:
            f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link))
            for stamp, proto, dest, sport, dport in rows:
                header = struct.pack(
                    "!BBHHHBBH4s4s",
                    0x45,
                    0,
                    40,
                    1,
                    0,
                    64,
                    proto,
                    0,
                    ipaddress.ip_address(self.pin[1]).packed,
                    dest.packed,
                )
                frame = bytes(14 if link == 1 else 0) + header + struct.pack("!HH16x", sport, dport)
                f.write(struct.pack("<IIII", stamp, 0, len(frame), len(frame)) + frame)
        return {
            "device": str(getattr(self.args, name)),
            "start": 0,
            "end": 10,
            "packets": len(rows),
            "dropped": 0,
            "if_dropped": 0,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }

    def check(self):
        return inspect(
            self.args,
            self.log,
            self.capture("tunnel", 101, self.tunnel),
            self.capture("physical", 1, self.controls),
            self.pin,
        )

    def test_udp_frames_are_not_a_quic_handshake(self):
        result = self.check()
        self.assertEqual(result["tunnel_udp"], 1)
        self.assertEqual(result["quic_handshakes"], 0)

    def test_physical_packet(self):
        self.controls.append(self.tunnel[0])
        with self.assertRaisesRegex(ValueError, "direct test packet"):
            self.check()

    def test_missing_control(self):
        self.controls.pop()
        with self.assertRaisesRegex(ValueError, "missing physical"):
            self.check()

    def test_missing_tls_response(self):
        self.log.pop(1)
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            self.check()

    def test_altered_capture(self):
        tunnel = self.capture("tunnel", 101, self.tunnel)
        (self.args.output / "tunnel.pcap").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "pcap hash"):
            inspect(
                self.args, self.log, tunnel, self.capture("physical", 1, self.controls), self.pin
            )

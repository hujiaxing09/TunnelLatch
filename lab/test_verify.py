"""Synthetic fixtures exercise the evidence decision, never WFP enforcement."""

import unittest

from verify import PROTOCOLS, evaluate


class Evaluation(unittest.TestCase):
    def setUp(self):
        header = {"event": "start", "run": "test", "host": "192.0.2.40", "base": 43100, "time": 10}
        self.client = [dict(header, pid=8, executable="Probe.exe", control=False)]
        self.control = [dict(header, pid=9, executable="Control.exe", control=True)]
        self.server = [{"event": "ready", "time": 8, "base": 43100}]
        self.rows = []
        for t in (19, 22, 26, 29, 32):
            for i, proto in enumerate(PROTOCOLS):
                self.rows.append((t, 6 if not i else 17, 43103 + i))
                for mode in ("fresh", "sticky"):
                    event = {
                        "run": "test",
                        "proto": proto,
                        "mode": mode,
                        "connection": str(t) if mode == "fresh" else "a",
                        "seq": 0 if mode == "fresh" else t,
                        "time": t,
                    }
                    for port, log in ((43100 + i, self.client), (43103 + i, self.control)):
                        log.append(dict(event, port=port, event="send"))
                        if log is self.control or t in (19, 32):
                            self.server.append(
                                dict(
                                    event,
                                    port=port,
                                    event="received",
                                    peer="direct" if log is self.control else "tunnel",
                                )
                            )
        for log in (self.client, self.control):
            log.append({"event": "finished", "time": 40, "run": "test"})
        self.server.append({"event": "finished", "time": 42})
        self.devices = {"nic"}
        self.captures = [({"device": "nic", "start": 9, "end": 41}, self.rows)]

    def check(self, case="outage", tunnel=None):
        return evaluate(
            self.client,
            self.server,
            self.captures,
            20,
            30,
            {"tunnel"} if tunnel is None else tunnel,
            self.devices,
            control=self.control,
            direct={"direct"},
            case=case,
        )

    def online(self):
        for r in self.client[1:-1]:
            if 20 < r["time"] < 30:
                self.server.append(dict(r, event="received", peer="tunnel"))
        self.server.sort(key=lambda r: r["time"])

    def test_complete_fixture(self):
        self.assertEqual(self.check()["protected_receipts"], 12)

    def test_direct_syn_and_datagrams_including_transition_edges(self):
        for i in range(3):
            for t in (19.9, 20, 30, 30.1):
                self.rows.append((t, 6 if not i else 17, 43100 + i))
                with self.assertRaisesRegex(ValueError, "direct packet"):
                    self.check()
                self.rows.pop()

    def test_missing_positive_control(self):
        self.rows[:] = [r for r in self.rows if r[2] != 43105]
        with self.assertRaisesRegex(ValueError, "control"):
            self.check()

    def test_capture_gap(self):
        self.rows[:] = [r for r in self.rows if r[2] != 43105 or r[0] == 22]
        with self.assertRaisesRegex(ValueError, "captured quic control"):
            self.check()

    def test_server_gap(self):
        self.server = [r for r in self.server if r.get("port") != 43103 or r["time"] == 22]
        with self.assertRaisesRegex(ValueError, "server tcp fresh control"):
            self.check()

    def test_wrong_probe_port(self):
        self.client[1]["port"] = 43104
        with self.assertRaisesRegex(ValueError, "wrong probe port"):
            self.check()

    def test_mixed_run(self):
        self.server[1]["run"] = "other"
        with self.assertRaisesRegex(ValueError, "server run"):
            self.check()

    def test_unexpected_peer(self):
        self.server[1]["peer"] = "direct"
        with self.assertRaisesRegex(ValueError, "source"):
            self.check()

    def test_server_packet_during_fault(self):
        self.online()
        with self.assertRaisesRegex(ValueError, "during fault"):
            self.check()

    def test_stopped_client(self):
        self.client = [r for r in self.client if r["time"] < 20 or r["time"] > 30]
        with self.assertRaisesRegex(ValueError, "probe activity"):
            self.check()

    def test_missing_established_connection(self):
        for r in self.client:
            if r.get("mode") == "sticky" and 20 <= r["time"] <= 30:
                r["connection"] = "different"
        with self.assertRaisesRegex(ValueError, "established"):
            self.check()

    def test_unmatched_payload(self):
        self.server[1]["seq"] += 1
        with self.assertRaisesRegex(ValueError, "unmatched receipt"):
            self.check()

    def test_shared_control(self):
        self.control[0]["executable"] = "PROBE.exe"
        with self.assertRaisesRegex(ValueError, "shared"):
            self.check()

    def test_wrong_control_baseline(self):
        with self.assertRaisesRegex(ValueError, "distinct"):
            self.check(tunnel={"tunnel", "direct"})

    def test_missing_physical_interface(self):
        self.devices.add("second")
        with self.assertRaisesRegex(ValueError, "missing"):
            self.check()

    def test_duplicate_capture(self):
        self.captures *= 2
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.check()

    def test_non_monotonic_timestamp(self):
        self.control[3]["time"] = 5
        with self.assertRaisesRegex(ValueError, "timeline"):
            self.check()

    def test_no_loopback(self):
        self.client[0]["host"] = "127.0.0.1"
        with self.assertRaisesRegex(ValueError, "separate"):
            self.check()

    def test_connected_traffic_must_continue(self):
        with self.assertRaisesRegex(ValueError, "insufficient tcp"):
            self.check(case="online")
        self.online()
        self.check(case="online")

    def test_exit_ip_change(self):
        self.online()
        with self.assertRaisesRegex(ValueError, "distinct tcp"):
            self.check(case="exit-change")
        for r in self.server:
            if r.get("peer") == "tunnel" and r["time"] > 25:
                r["peer"] = "tunnel2"
        self.check(case="exit-change", tunnel={"tunnel", "tunnel2"})

    def test_deny_entire_run_including_ipv6(self):
        self.client[0]["host"] = self.control[0]["host"] = "2001:db8::2"
        with self.assertRaisesRegex(ValueError, "IPv6"):
            self.check()
        self.server = [r for r in self.server if r.get("peer") != "tunnel"]
        self.check(case="deny", tunnel=set())
        self.server.insert(1, dict(self.client[1], event="received", peer="direct"))
        with self.assertRaisesRegex(ValueError, "unexpected source"):
            self.check(case="deny", tunnel=set())

    def test_bind_can_only_test_denial_with_a_matching_control(self):
        self.client[0]["bind"] = "10.0.0.3"
        with self.assertRaisesRegex(ValueError, "bound probe"):
            self.check()
        self.server = [r for r in self.server if r.get("peer") != "tunnel"]
        with self.assertRaisesRegex(ValueError, "bound probe"):
            self.check(case="deny", tunnel=set())
        self.control[0]["bind"] = "10.0.0.3"
        self.check(case="deny", tunnel=set())


if __name__ == "__main__":
    unittest.main()

"""Validate LAN denial evidence for a missing or active tunnel. Does not certify tunnel failover."""

import argparse
import ipaddress
import json
import re
import struct
import sys
from pathlib import Path

from verify import PROTOCOLS, capture, gap, load, payload, require


def evaluate(folder, peer):
    probe, control, server, timeline = (
        load(folder / (name + ".jsonl")) for name in ("client", "control", "server", "timeline")
    )
    for name in ("client", "control", "server"):
        require((folder / (name + ".err")).stat().st_size == 0, f"inspect {name}.err")
    run = probe[0]["run"]
    host = ipaddress.IPv4Address(probe[0]["host"])
    base = 43440
    require(
        not host.is_loopback and host != peer and not peer.is_loopback,
        "expected distinct LAN hosts",
    )
    require(
        probe[0]["pid"] != control[0]["pid"]
        and probe[0]["executable"].casefold() != control[0]["executable"].casefold(),
        "shared image",
    )
    events = [
        "before-enable",
        "enabled",
        "before-loss-test",
        "service-restarted",
        "before-disable",
        "disabled",
    ]
    require(
        [m["event"] for m in timeline] == events
        and all(m["run"] == run and m["seq"] == i for i, m in enumerate(timeline)),
        "missing timeline",
    )
    local = [m["time"] for m in timeline]
    require(local == sorted(local) and local[4] - local[1] > 25, "invalid test duration")
    for records, is_control in ((probe, False), (control, True)):
        first, last = records[0], records[-1]
        require(
            first["event"] == "start"
            and first["base"] == base
            and first["control"] is is_control
            and first["host"] == str(host)
            and last["event"] == "finished"
            and all(r["run"] == run for r in records)
            and first["time"] < local[0] - 4
            and last["time"] > local[5] + 4,
            "incomplete client log",
        )

    command_log = (folder / "commands.txt").read_text(encoding="utf-8")
    for log in (probe, control):
        require(f" probe-exit {log[0]['pid']} 0\n" in command_log, "missing clean process exit")
    loss = [
        json.loads(line) for line in re.findall(r'\{"event":"[^"]+","time":[0-9.]+\}', command_log)
    ]
    require(
        [x["event"] for x in loss]
        == ["loss-requested", "service-down", "restart-requested", "service-started"],
        "missing service events",
    )
    service = [x["time"] for x in loss]
    require(
        local[2] <= service[0] <= service[1] < service[2] <= service[3] <= local[3]
        and service[2] - service[1] >= 14.9,
        "incomplete service outage",
    )
    marks = []
    prefix = f"TL1 mark-{run} fresh 000000000000 ".encode()

    def datagram(t, port, payload):
        if port == base + 4 and payload.startswith(prefix):
            marks.append((int(payload[len(prefix) :]), t))

    meta, rows = capture(folder / "wlan.pcap", host, base, source=peer, datagram=datagram)
    require(
        meta["device"] != "Loopback" and [i for i, _ in marks] == list(range(6)), "pcap markers"
    )
    wire = [t for _, t in marks]
    require(
        server[0]["event"] == "ready"
        and server[0]["host"] == str(host)
        and server[0]["base"] == base
        and server[-1]["event"] == "finished",
        "server interval",
    )
    remote_marks = [r for r in server if r.get("run") == "mark-" + run]
    require([r["seq"] for r in remote_marks] == list(range(6)), "server markers")
    remote = [r["time"] for r in remote_marks]
    for times in (wire, remote):
        require(
            times == sorted(times)
            and all(abs((t - times[0]) - (u - local[0])) < 0.25 for t, u in zip(times, local)),
            "timeline mismatch",
        )
    require(all(abs(t - u) < 0.25 for t, u in zip(remote, wire)), "receiver timestamp mismatch")
    observed = [r for r in server if r["event"] == "received"]
    require(
        all(r["peer"] == str(peer) and r["run"] in (run, "mark-" + run) for r in observed),
        "unrelated traffic",
    )
    require(
        meta["start"] <= min(r["time"] for r in observed)
        and meta["end"] >= max(r["time"] for r in observed),
        "capture does not span receipts",
    )
    data = [r for r in observed if r["run"] == run]
    sent = {payload(r) for log in (probe, control) for r in log if r["event"] == "send"}
    require(all(payload(r) in sent for r in data), "unmatched server receipt")
    protected = [r for r in data if r["port"] < base + 3]
    require(
        not any(remote[1] <= r["time"] <= remote[4] for r in protected), "received during denial"
    )
    counts = {}
    for i, proto in enumerate(PROTOCOLS):
        target = [t for t, _, port in rows if port == base + i]
        require(
            any(wire[0] - 5 < t < wire[0] for t in target) and any(t > wire[5] for t in target),
            f"missing {proto} wire baseline or recovery",
        )
        require(not any(wire[1] <= t <= wire[4] for t in target), f"{proto} packet during denial")
        controls = [t for t, _, port in rows if port == base + 3 + i]
        gap(controls, wire[1], wire[4], 2, f"captured {proto} control")
        for mode in ("fresh", "sticky"):
            label = f"{proto} {mode}"
            received = [r for r in data if r["proto"] == proto and r["mode"] == mode]
            before = [
                r
                for r in received
                if r["port"] == base + i and remote[0] - 5 < r["time"] < remote[0]
            ]
            after = [r for r in received if r["port"] == base + i and remote[5] < r["time"]]
            require(before and after, f"no {label} baseline or recovery")
            gap(
                [r["time"] for r in received if r["port"] == base + 3 + i],
                remote[1],
                remote[4],
                4,
                f"server {label} control",
            )
            activity = [
                r
                for r in probe
                if r.get("proto") == proto
                and r["mode"] == mode
                and r["port"] == base + i
                and r["event"] in ("attempt", "send")
            ]
            gap([r["time"] for r in activity], local[1], local[4], 5, label)
            if mode == "sticky":
                old = {r["connection"] for r in before if r["seq"] > 0}
                require(
                    any(
                        r["event"] == "send"
                        and r["connection"] in old
                        and local[1] <= r["time"] <= local[4]
                        for r in activity
                    ),
                    f"existing {proto} was not exercised",
                )
        counts[proto] = {
            "before": sum(t < wire[0] for t in target),
            "enabling": sum(wire[0] <= t < wire[1] for t in target),
            "denied": 0,
            "disabling": sum(wire[4] < t <= wire[5] for t in target),
            "after": sum(t > wire[5] for t in target),
            "control_receipts": sum(
                remote[1] <= r["time"] <= remote[4] and r["port"] == base + 3 + i for r in data
            ),
        }
    return {
        "run": run,
        "crash": "-SimulateCrash" in command_log,
        "packets": meta["packets"],
        "transition_review": any(c["enabling"] or c["disabling"] for c in counts.values()),
        "blocked_seconds": round(wire[4] - wire[1], 3),
        "stopped_seconds": round(service[2] - service[1], 3),
        "receiver_observations": counts,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("peer", type=ipaddress.IPv4Address, help="probe's LAN IPv4 address")
    args = parser.parse_args()
    try:
        print(json.dumps(evaluate(args.folder, args.peer), indent=2))
    except (ValueError, KeyError, IndexError, OSError, struct.error, TypeError) as exc:
        sys.exit(f"FAILED OR INCONCLUSIVE: {exc}")

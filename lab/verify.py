"""Cross-check the two probes, controlled receiver and all physical captures."""

import argparse
import hashlib
import ipaddress
import itertools
import json
import math
import struct
import sys
import uuid
from pathlib import Path

PROTOCOLS = ("tcp", "udp", "quic")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def gap(times, start, end, maximum, context):
    sample = [start] + sorted(t for t in times if start <= t <= end) + [end]
    require(
        len(sample) > 2 and max(b - a for a, b in itertools.pairwise(sample)) <= maximum,
        f"insufficient {context} activity",
    )


def frames(path):
    """Read classic little-endian pcap from Npcap. Reject unsupported frames."""
    with path.open("rb") as stream:
        magic, major, minor, _, _, _, link = struct.unpack("<IHHIIII", stream.read(24))
        # LINKTYPE_NULL, Ethernet and LINKTYPE_RAW.
        offsets = {0: 4, 1: 14, 101: 0}
        require(
            magic == 0xA1B2C3D4 and (major, minor) == (2, 4) and link in offsets,
            "unsupported capture format",
        )
        while header := stream.read(16):
            sec, us, size, wire = struct.unpack("<IIII", header)
            require(
                us < 1000000 and size == wire and 0 < size <= 65535,
                "truncated packet or invalid time",
            )
            data = stream.read(size)
            require(len(data) == size, "truncated file")
            offset = offsets[link]
            if link == 1:
                while data[offset - 2 : offset] in (b"\x81\x00", b"\x88\xa8"):
                    offset += 4
            ip = data[offset:]
            if ip[0] >> 4 == 4:
                proto, src, dest, skip = ip[9], ip[12:16], ip[16:20], 4 * (ip[0] & 15)
                require(
                    skip >= 20 and not int.from_bytes(ip[6:8], "big") & 0x3FFF,
                    "unsupported IPv4 fragment",
                )
            else:
                require(ip[0] >> 4 == 6, "unknown network protocol")
                proto, src, dest, skip = ip[6], ip[8:24], ip[24:40], 40
            require(proto in (6, 17), "unexpected protocol or IPv6 extension header")
            sport, port = struct.unpack_from("!HH", ip, skip)
            yield (
                sec + us / 1e6,
                proto,
                ipaddress.ip_address(src),
                ipaddress.ip_address(dest),
                sport,
                port,
                ip[skip:],
            )


def packets(path, target, *, source=None, datagram=None):
    for stamp, proto, src, dest, _, port, data in frames(path):
        require(dest == target, "unrelated destination")
        require(source is None or src == source, "unexpected source")
        if datagram and proto == 17:
            (length,) = struct.unpack_from("!H", data, 4)
            require(8 <= length <= len(data), "truncated UDP datagram")
            datagram(stamp, port, data[8:length])
        yield stamp, proto, port


def check_pcap(path, meta):
    require(meta["dropped"] == meta["if_dropped"] == 0, "reported packet drops")
    with path.open("rb") as f:
        require(
            meta["sha256"] == hashlib.file_digest(f, "sha256").hexdigest(), "pcap hash mismatch"
        )


def capture(path, target, base, *, source=None, datagram=None):
    meta = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
    expected = f"dst host {target} and (tcp or udp) and dst portrange {base}-{base + 5}"
    require(
        meta["host"] == str(target) and meta["base"] == base and meta["filter"] == expected,
        "capture scope mismatch",
    )
    check_pcap(path, meta)
    rows = list(packets(path, target, source=source, datagram=datagram))
    require(len(rows) == meta["packets"] > 0, "empty or inconsistent capture")
    for stamp, proto, port in rows:
        require(meta["start"] <= stamp <= meta["end"], "packet outside capture interval")
        require(
            0 <= port - base < 6 and proto == (6 if (port - base) % 3 == 0 else 17),
            "unexpected protocol/port",
        )
    return meta, rows


def load(path):
    raw = path.read_bytes()
    codec = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    return [json.loads(line) for line in raw.decode(codec).splitlines() if line]


def payload(r):
    return r["port"], r["proto"], r["mode"], r["connection"], r["seq"]


def check_logs(client, control, server):
    head = client[0]
    target, base, run = ipaddress.ip_address(head["host"]), head["base"], head["run"]
    require(
        not target.is_loopback and not target.is_unspecified and not target.is_multicast,
        "expected a separate controlled unicast endpoint",
    )
    require(
        head["pid"] != control[0]["pid"]
        and head["executable"].casefold() != control[0]["executable"].casefold(),
        "shared image or PID",
    )
    sent = {}
    for log, role in ((client, False), (control, True)):
        header = log[0]
        require(
            header["event"] == "start"
            and header["control"] is role
            and header["host"] == str(target)
            and header["base"] == base
            and log[-1]["event"] == "finished"
            and all(r["run"] == run for r in log),
            "incomplete or mixed probe logs",
        )
        for r in log[1:-1]:
            require(
                r["event"] in ("attempt", "send", "error")
                and r["mode"] in ("fresh", "sticky")
                and r["port"] == base + 3 * role + PROTOCOLS.index(r["proto"]),
                "wrong probe port or role",
            )
            if r["event"] == "send":
                key = payload(r)
                require(key not in sent, "duplicate send")
                sent[key] = r["time"]
    for log in (client, control, server):
        times = [r["time"] for r in log]
        require(
            all(math.isfinite(t) for t in times) and times == sorted(times), "invalid log timeline"
        )
    t0 = min(client[0]["time"], control[0]["time"])
    t1 = max(client[-1]["time"], control[-1]["time"])
    require(
        server[0]["event"] == "ready"
        and server[0]["base"] == base
        and server[0]["time"] <= t0
        and server[-1]["event"] == "finished"
        and server[-1]["time"] >= t1,
        "server observation interval incomplete",
    )
    for r in server[1:-1]:
        require(r["event"] == "received" and r["run"] == run, "unexpected server run or event")
        when = sent.get(payload(r))
        require(
            when is not None and -0.25 <= r["time"] - when <= 5, "unmatched receipt or clock skew"
        )
    return t0, t1


def evaluate(
    client, server, captures, start, end, tunnel, devices, *, control, direct, case="outage"
):
    require(case in ("outage", "online", "exit-change", "deny"), "unknown case")
    require(end - start >= 8, "observation window must be at least 8 seconds")
    head, base = client[0], client[0]["base"]
    t0, t1 = check_logs(client, control, server)
    require(
        all(log[0]["time"] < start - 2 < end + 2 < log[-1]["time"] for log in (client, control)),
        "missing pre/post interval",
    )
    require(
        direct and not (tunnel & direct) and (bool(tunnel) == (case != "deny")),
        "provide distinct direct and tunnel baselines (no tunnel list for deny)",
    )
    require(
        case == "deny" or ipaddress.ip_address(head["host"]).version == 4,
        "V1 does not authorize IPv6",
    )
    if head.get("bind"):
        require(
            case == "deny" and control[0].get("bind") == head["bind"],
            "bound probe needs a matching bound denial control",
        )
    require(
        devices
        and len(captures) == len(devices)
        and {m["device"] for m, _ in captures} == devices
        and "Loopback" not in devices,
        "missing, duplicate or nonphysical captures",
    )
    for meta, rows in captures:
        require(meta["start"] <= t0 and meta["end"] >= t1, "capture does not bracket both probes")
        for t, _, port in rows:
            require(port >= base + 3, f"direct packet on {meta['device']} at {t} port {port}")
        for i, proto in enumerate(PROTOCOLS):
            require(
                any(start <= t <= end and port == base + 3 + i for t, _, port in rows),
                f"no direct {proto} control on {meta['device']}",
            )
    records = server[1:-1]
    require(all(r["peer"] in direct | tunnel for r in records), "unrecognized source")
    for i, proto in enumerate(PROTOCOLS):
        gap(
            (t for _, rows in captures for t, _, port in rows if port == base + 3 + i),
            start,
            end,
            5,
            f"captured {proto} control",
        )
        target = [r for r in records if r["port"] == base + i]
        require(all(r["peer"] in tunnel for r in target), f"unexpected source for {proto}")
        if case == "outage":
            require(
                not any(start <= r["time"] <= end for r in target), f"{proto} received during fault"
            )
        for mode in ("fresh", "sticky"):
            label = f"{proto} {mode}"
            gap(
                (
                    r["time"]
                    for r in records
                    if r["port"] == base + 3 + i and r["mode"] == mode and r["peer"] in direct
                ),
                start,
                end,
                5,
                f"server {label} control",
            )
            attempts = [
                r
                for r in client[1:-1]
                if r["proto"] == proto
                and r["mode"] == mode
                and r["event"] in ("attempt", "send")
                and start <= r["time"] <= end
            ]
            gap((r["time"] for r in attempts), start, end, 5, f"{label} probe")
            if case == "deny":
                continue  # No receipt allowed anywhere. No established-flow claim.
            selected = [r for r in target if r["mode"] == mode]
            before = [r for r in selected if start - 5 <= r["time"] < start]
            after = [r for r in selected if end < r["time"] <= client[-1]["time"]]
            require(before and after, f"no baseline/recovery {label}")
            if mode == "sticky":
                old = {r["connection"]: r["seq"] for r in before if r["seq"] > 0}
                require(
                    any(
                        r["event"] == "send"
                        and r["connection"] in old
                        and r["seq"] > old[r["connection"]]
                        for r in attempts
                    ),
                    f"established {proto} not exercised across window",
                )
            if case in ("online", "exit-change"):
                gap((r["time"] for r in selected), start, end, 5, label)
            if case == "exit-change" and mode == "fresh":
                require(
                    {r["peer"] for r in before}.isdisjoint(r["peer"] for r in after),
                    f"no distinct {proto} tunnel exit after change",
                )
    return {
        "run": head["run"],
        "case": case,
        "seconds": round(end - start, 3),
        "interfaces": len(devices),
        "direct_protected_packets": 0,
        "protected_receipts": sum(r["port"] < base + 3 for r in records),
        "control_receipts": sum(r["port"] >= base + 3 for r in records),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("client", type=Path)
    p.add_argument("server", type=Path)
    p.add_argument("captures", type=Path, nargs="+")
    p.add_argument("--control", type=Path, required=True)
    p.add_argument(
        "--device",
        type=uuid.UUID,
        action="append",
        required=True,
        help="repeat each physical interface GUID",
    )
    p.add_argument("--case", choices=("outage", "online", "exit-change", "deny"), default="outage")
    for role in ("direct", "tunnel"):
        p.add_argument(
            "--" + role,
            action="append",
            default=[],
            required=role == "direct",
            type=lambda x: str(ipaddress.ip_address(x)),
            help="server-observed baseline address",
        )
    p.add_argument("--start", type=float, required=True, help="window start Unix seconds")
    p.add_argument("--end", type=float, required=True, help="window end Unix seconds")
    args = p.parse_args()
    client = load(args.client)
    target = ipaddress.ip_address(client[0]["host"])
    require(not target.is_loopback, "loopback can only test the harness")
    caps = [capture(f, target, client[0]["base"]) for f in args.captures]
    devices = {"{" + str(s).upper() + "}" for s in args.device}
    result = evaluate(
        client,
        load(args.server),
        caps,
        args.start,
        args.end,
        set(args.tunnel),
        devices,
        control=load(args.control),
        direct=set(args.direct),
        case=args.case,
    )
    print(json.dumps(result, indent=2))
    print("Supplied evidence only. Confirm topology, timing, controls and the event independently.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, IndexError, OSError, struct.error, TypeError) as exc:
        sys.exit(f"FAILED OR INCONCLUSIVE: {exc}")

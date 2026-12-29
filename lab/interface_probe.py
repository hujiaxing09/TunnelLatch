"""Observe a pinned IPv4 test on two NICs. Does not install or test WFP rules."""

import argparse
import ipaddress
import json
import socket
import subprocess
import sys
import threading
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from capture import collect
from verify import check_pcap, frames, load, require


def route(args):
    data = subprocess.check_output(
        [args.ctl.resolve(strict=True), "route", str(args.tunnel), str(args.address)],
        encoding="utf-8",
    )
    fields = dict(field.split("=") for field in data.split())
    return fields["ifIndex"], fields["source"]


def control(peer, port):
    # An authorized LAN host with SSH. No credentials or SSH client data sent.
    with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.settimeout(2)
        tcp.bind(("0.0.0.0", port))
        udp.bind(("0.0.0.0", port))
        tcp.connect((str(peer), 22))
        udp.sendto(b"TunnelLatch LAN capture control", (str(peer), 43444))


def inspect(args, logs, tunnel, physical, pin):
    require(
        logs[0]["event"] == "start"
        and logs[-1]["event"] == "finished"
        and logs[0]["port"] == args.base
        and logs[0]["peer"] == [str(args.address), 443]
        and logs[0]["pin"] == list(pin),
        "incomplete probe or missing pin",
    )
    t0, t1 = logs[0]["time"], logs[-1]["time"]
    result = Counter()
    for name, device, meta in (
        ("tunnel", args.tunnel, tunnel),
        ("physical", args.physical, physical),
    ):
        require(
            uuid.UUID(meta["device"]) == device and meta["start"] <= t0 < t1 <= meta["end"],
            "wrong device or incomplete capture",
        )
        path = args.output / (name + ".pcap")
        check_pcap(path, meta)
        rows = list(frames(path))
        require(len(rows) == meta["packets"], "inconsistent capture")
        markers = set()
        for ts, proto, src, dst, sport, port, _ in rows:
            require(meta["start"] <= ts <= meta["end"], "packet outside capture interval")
            if dst == args.control:
                require(
                    name == "physical" and port == (22 if proto == 6 else 43444),
                    "unexpected control route or port",
                )
                if (sport == args.base + 95 and ts < t0) or (sport == args.base + 96 and ts >= t1):
                    markers.add((sport, proto))
                result["control_frames"] += 1
                continue
            require(
                dst == args.address and port == 443 and args.base <= sport < args.base + 91,
                "unexpected endpoint",
            )
            require(
                name == "tunnel", f"direct test packet on physical NIC at {ts}, source port {sport}"
            )
            require(str(src) == pin[1], "unexpected tunnel source")
            result["tunnel_tcp" if proto == 6 else "tunnel_udp"] += 1
        if name == "physical":
            require(
                markers == {(args.base + n, p) for n in (95, 96) for p in (6, 17)},
                "missing physical TCP/UDP controls",
            )
    require(result["tunnel_tcp"] and result["tunnel_udp"], "missing tunnel traffic")
    result["https_ok"] = sum(r["event"] == "response" and 200 <= r["status"] < 400 for r in logs)
    result["quic_handshakes"] = sum(r["event"] == "quic-connected" for r in logs)
    result["quic_pongs"] = sum(r["event"] == "pong" for r in logs)
    require(result["https_ok"], "no verified HTTPS response")
    return dict(result, physical_test_frames=0, seconds=round(t1 - t0, 3))


def run(args):
    pin = route(args)
    args.output.mkdir(parents=True, exist_ok=False)
    b = args.base
    bpf = (
        f"((dst host {args.address} and dst port 443 and src portrange {b}-{b + 90}) or "
        f"(dst host {args.control} and src portrange {b + 95}-{b + 96} and "
        "(tcp dst port 22 or udp dst port 43444))) and (tcp or udp)"
    )
    log = args.output / "probe.jsonl"
    with ThreadPoolExecutor(2) as pool:
        jobs = []
        for name, nic in (("tunnel", args.tunnel), ("physical", args.physical)):
            ready = threading.Event()
            job = pool.submit(
                collect,
                str(nic),
                bpf,
                args.seconds + 10,
                args.output / (name + ".pcap"),
                ready=ready,
            )
            jobs.append(job)
            if not ready.wait(4):
                job.result(timeout=1)
                raise RuntimeError("capture did not start")
        control(args.control, b + 95)
        with log.open("xb") as stream:
            subprocess.run(
                [
                    sys.executable,
                    Path(__file__).with_name("path_probe.py"),
                    args.hostname,
                    str(args.address),
                    str(b),
                    "--seconds",
                    str(args.seconds),
                    "--pin",
                    *pin,
                ],
                stdout=stream,
                check=True,
                timeout=args.seconds + 8,
            )
        control(args.control, b + 96)
        require(route(args) == pin, "route changed during observation")
        summary = inspect(args, load(log), jobs[0].result(), jobs[1].result(), pin)
    text = json.dumps(summary, indent=2)
    (args.output / "summary.json").write_text(text, encoding="utf-8")
    print(text, "\nPinned online observation only. No WFP or outage verdict.")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path)
    p.add_argument("hostname")
    p.add_argument("address", type=ipaddress.IPv4Address)
    p.add_argument(
        "--control",
        required=True,
        type=ipaddress.IPv4Address,
        help="authorized private LAN host with SSH and a UDP test port (43444)",
    )
    p.add_argument("--tunnel", required=True, type=uuid.UUID)
    p.add_argument("--physical", required=True, type=uuid.UUID)
    p.add_argument("--ctl", type=Path, default=Path(__file__).resolve().parents[1] / "tlctl.exe")
    p.add_argument("--seconds", type=int, default=15)
    p.add_argument("--base", type=int, default=41800)
    a = p.parse_args()
    if (
        not 1024 <= a.base <= 65436
        or not 6 <= a.seconds <= 120
        or a.tunnel == a.physical
        or not a.address.is_global
        or a.address.is_multicast
        or not any(
            a.control in ipaddress.ip_network(n)
            for n in ("192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8")
        )
    ):
        p.error("check the two interfaces, public target, private control, duration and ports")
    run(a)

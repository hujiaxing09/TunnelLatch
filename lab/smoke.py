"""Exercise lab tooling over loopback only. Does not enable TunnelLatch."""

import argparse
import ipaddress
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from verify import PROTOCOLS, capture, load, require

HERE = Path(__file__).resolve().parent
PY = sys.executable
FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def run(folder, host, base, cert, key):
    num = ipaddress.ip_address(host).version
    server = folder / f"server{num}.jsonl"
    client = folder / f"client{num}.jsonl"
    control = folder / f"control{num}.jsonl"
    pcap = folder / f"loop{num}.pcap"
    traffic = [PY, HERE / "traffic.py"]
    options = ["--base", str(base)]
    with (
        server.open("xb") as s,
        client.open("xb") as c,
        subprocess.Popen(
            traffic + ["server", host, cert, key, "--seconds", "10"] + options,
            stdout=s,
            creationflags=FLAGS,
        ) as receiver,
        subprocess.Popen(
            [PY, HERE / "capture.py", "Loopback", host, pcap, "--seconds", "9"] + options,
            creationflags=FLAGS,
        ) as collector,
    ):
        time.sleep(2)
        require(receiver.poll() is None and collector.poll() is None, "startup failed")
        probe = traffic + ["probe", host, cert, f"smoke{num}", "--seconds", "4"] + options
        with (
            control.open("xb") as log,
            subprocess.Popen(
                probe + ["--control", "--bind", host], stdout=log, creationflags=FLAGS
            ) as other,
        ):
            subprocess.run(probe, stdout=c, creationflags=FLAGS, check=True, timeout=20)
            require(other.wait(15) == 0, "control failed")
        require(receiver.wait(15) == collector.wait(15) == 0, "receiver or capture failed")
    _, rows = capture(pcap, ipaddress.ip_address(host), base)
    seen = load(server)
    for start, path in ((base, client), (base + 3, control)):
        sent = load(path)
        require(
            sent[-1]["event"] == "finished" and not any(r["event"] == "error" for r in sent),
            "probe errors",
        )
        counts = Counter(
            (r["proto"], r["mode"])
            for r in seen
            if r["event"] == "received" and start <= r["port"] < start + 3
        )
        for i, proto in enumerate(PROTOCOLS):
            require(
                counts[proto, "sticky"] >= 3 and counts[proto, "fresh"] >= 2,
                f"receiver did not observe both modes for {proto}",
            )
            require(any(row[2] == start + i for row in rows), f"no {proto} packets")
        print(path.name, dict(counts))
    print(host, len(rows), "packets on six test ports")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    args.folder.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = Path(tmp) / "lab.crt", Path(tmp) / "lab.key"
        subprocess.run(
            [PY, HERE / "traffic.py", "cert", cert, key], check=True, creationflags=FLAGS
        )
        run(args.folder, "127.0.0.1", 45140, cert, key)
        run(args.folder, "::1", 45160, cert, key)
    print("Loopback harness OK. No WFP or tunnel verdict.")

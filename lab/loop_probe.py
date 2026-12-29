"""Observe the installed tlprobe on 127.0.0.1 only. No elevation or policy edits."""

import argparse
import ipaddress
import json
import socket
import subprocess
import threading
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from installed import install_dir

from capture import capture as collect
from verify import capture, frames, require


def protection(ctl, probe):
    try:
        reply = subprocess.run(
            [ctl, "snapshot"],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=3,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if reply.returncode:
            return "unknown"
        config = tomllib.loads(reply.stdout.decode("utf-8"))
        if not config["enabled"] or probe not in map(Path, config["paths"]):
            return "not_selected"
        modes = config.get("loopback")
        index = list(map(Path, config["paths"])).index(probe)
        if modes and modes[index] != "strict":
            # Services before 0.2.2 have no modes and are always strict.
            return f"loopback_{modes[index]}"
        return "selected"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def run(folder, ctl, base):
    probe = install_dir() / "tlprobe.exe"
    require(probe.is_file(), "installed tlprobe.exe required")
    folder.mkdir(parents=True)
    host = "127.0.0.1"
    before = protection(ctl, probe)
    pcap = folder / "loop.pcap"
    ready = threading.Event()
    with socket.socket() as target, socket.socket() as control, ThreadPoolExecutor(3) as pool:
        for listener, port in ((target, base), (control, base + 3)):
            listener.bind((host, port))
            listener.listen(8)
        target.settimeout(0.25)
        control.settimeout(1)

        def marker():
            with socket.create_connection((host, base + 3), timeout=1) as s:
                conn, peer = control.accept()
                conn.close()
                require(peer == s.getsockname(), "unrelated control connection")
                return peer[1]

        def attempt(index):
            with (folder / f"probe{index}.txt").open("xb") as out:
                subprocess.run(
                    [probe],
                    input=f"{host}:{base}\nq\n".encode(),
                    stdout=out,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                    timeout=7,
                    check=True,
                )

        job = pool.submit(collect, "Loopback", host, base, 9, pcap, ready=ready)
        if not ready.wait(2):
            job.result(timeout=1)
            raise RuntimeError("capture not ready")
        first = marker()
        list(pool.map(attempt, (1, 2)))
        accepted = []
        while True:
            try:
                conn, peer = target.accept()
            except TimeoutError:
                break
            conn.close()
            accepted.append(peer[1])
        last = marker()
        (folder / "receiver.json").write_text(
            json.dumps({"marker_ports": [first, last], "accepted_ports": accepted}, indent=2),
            encoding="utf-8",
        )
        job.result()
    after = protection(ctl, probe)
    meta, rows = capture(pcap, ipaddress.ip_address(host), base, source=ipaddress.ip_address(host))
    syns = [
        (sport, port)
        for _, proto, _, _, sport, port, data in frames(pcap)
        if proto == 6 and data[13] & 2
    ]
    require(
        syns and syns[0] == (first, base + 3) and syns[-1] == (last, base + 3) and first != last,
        "missing control connections around probes",
    )
    require(set(accepted) <= {s for s, p in syns if p == base}, "missing probe SYN")
    observed = sum(port == base for _, _, port in rows)
    result = {
        "policy_before": before,
        "policy_after": after,
        "attempts": 2,
        "accepted": len(accepted),
        "probe_packets": observed,
        "control_packets": len(rows) - observed,
        "total": meta["packets"],
    }
    (folder / "observation.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(result, "\nLocal TCP observation only. No tunnel or external leak verdict.")
    if before == after == "selected":
        require(not observed and not accepted, "traffic reached loopback for selected tlprobe")
    else:
        print("No confirmed strict coverage of tlprobe. Do not infer policy behavior.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument(
        "--ctl", type=Path, default=Path(__file__).resolve().parents[1] / "tlctl.exe"
    )
    parser.add_argument("--base", type=int, default=45180)
    args = parser.parse_args()
    if not 1024 <= args.base <= 65530:
        parser.error("choose six available test ports")
    run(args.folder, args.ctl.resolve(), args.base)

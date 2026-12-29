"""Collect evidence in an isolated lab. Never changes policy, tunnel, routes or service state."""

import argparse
import ipaddress
import json
import subprocess
import threading
import time
import tomllib
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from installed import install_dir

from capture import capture
from verify import load, require

LAB = Path(__file__).resolve().parent


def preflight(snapshot, probe, control, devices):
    require(
        probe.name.lower() == "probe.exe" and control.name.lower() == "control.exe",
        "use independent lab executables Probe.exe and Control.exe",
    )
    require(
        snapshot["enabled"] and list(map(Path, snapshot["paths"])) == [probe],
        "enable protection for the dedicated Probe.exe alone",
    )
    require(not snapshot.get("waiting"), "exit old instances before starting the trial")
    require(devices and len(set(devices)) == len(devices), "choose each physical NIC once")
    require(
        uuid.UUID(snapshot["interface"]["guid"]) not in devices,
        "the selected interface cannot also be the physical control NIC",
    )


def run(args):
    host = args.host
    require(
        not host.is_loopback and not host.is_unspecified and not host.is_multicast,
        "use the authorized controlled receiver address",
    )
    probe, control = (p.resolve(strict=True) for p in (args.probe, args.control))
    require(not probe.samefile(control), "shared executable")
    cert = args.cert.resolve(strict=True)
    ctl = install_dir() / "tlctl.exe"
    state = tomllib.loads(subprocess.check_output([ctl, "snapshot"], timeout=5).decode("utf-8"))
    preflight(state, probe, control, args.device)
    out = args.output
    out.mkdir(parents=True)
    trial = uuid.uuid4().hex
    print("Run", trial, "initial grant", state["granted"], "interface", state["interface"]["guid"])
    with ThreadPoolExecutor(len(args.device)) as pool:
        jobs = []
        for device in args.device:
            ready = threading.Event()
            job = pool.submit(
                capture,
                str(device),
                str(host),
                args.base,
                args.seconds + 20,
                out / f"{device}.pcap",
                ready=ready,
            )
            jobs.append(job)
            if not ready.wait(3):
                job.result(timeout=1)
                raise RuntimeError("capture not ready")
        children = []
        for name, exe, source in (
            ("control", control, args.control_bind),
            ("client", probe, args.bind),
        ):
            cmd = [
                exe,
                "-B",
                LAB / "traffic.py",
                "probe",
                str(host),
                cert,
                trial,
                "--base",
                str(args.base),
                "--seconds",
                str(args.seconds),
            ]
            if source:
                cmd.extend(["--bind", str(source)])
            if name == "control":
                cmd.append("--control")
            with (out / f"{name}.jsonl").open("xb") as log, (out / f"{name}.err").open("xb") as err:
                child = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=err,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
                children.append((name, exe, child))
        time.sleep(3)
        for name, exe, child in children:
            with (out / f"{name}.jsonl").open(encoding="utf-8") as f:
                head = json.loads(f.readline())
            require(
                child.poll() is None
                and child.pid == head["pid"]
                and Path(head["executable"]) == exe,
                "launcher or wrong socket owner, discard trial",
            )
        print(
            f"Probes started. Unix time {time.time():.3f}. Confirm receiver baselines before the event.",
            flush=True,
        )
        for name, _, child in children:
            require(
                child.wait(timeout=args.seconds + 15) == 0
                and not (out / f"{name}.err").stat().st_size,
                f"inspect {name}.err",
            )
            require(load(out / f"{name}.jsonl")[-1]["event"] == "finished", "probe log incomplete")
        for job in jobs:
            job.result()
    print("Collection finished. Run verify.py with the separate server log and event timestamps.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", type=ipaddress.ip_address)
    for option in ("probe", "control", "cert", "output"):
        parser.add_argument(option, type=Path)
    parser.add_argument("--device", type=uuid.UUID, action="append", required=True)
    parser.add_argument("--control-bind", type=ipaddress.ip_address)
    parser.add_argument("--bind", type=ipaddress.ip_address, help="denial experiment only")
    parser.add_argument("--base", type=int, default=43440)
    parser.add_argument("--seconds", type=int, default=120)
    args = parser.parse_args()
    if not 1024 <= args.base <= 65530 or not 30 <= args.seconds <= 3600:
        parser.error("choose six valid ports and 30 to 3600 seconds")
    if args.bind and args.bind != args.control_bind:
        parser.error("bound denial needs the same --control-bind")
    run(args)

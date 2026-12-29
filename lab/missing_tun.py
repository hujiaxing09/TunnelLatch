"""Exercise LAN denial with a missing TUN or a selected online TUN/TAP."""

import argparse
import ipaddress
import json
import os
import socket
import subprocess
import time
import tomllib
import uuid
from pathlib import Path

from installed import install_dir

GUID = "d1381089-d71d-4eb6-9b83-4e459c00f667"
INTERFACE = {"guid": GUID, "description": "TL lab missing device", "kind": 53}


def main(args):
    directory = install_dir()
    ctl = directory / "tlctl.exe"
    config = directory / "policy.toml"
    probe, control = args.probe.resolve(strict=True), args.control.resolve(strict=True)
    lab = Path(__file__).resolve().parent
    if (
        probe.name.lower() != "probe.exe"
        or control.name.lower() != "control.exe"
        or probe.samefile(control)
    ):
        raise ValueError("Use dedicated Probe.exe and Control.exe images")
    host = str(ipaddress.IPv4Address(args.host))
    if host.startswith(("127.", "0.")) or not ipaddress.ip_address(host).is_private:
        raise ValueError("Use a controlled private IPv4 LAN receiver")
    out = args.output
    out.mkdir()
    run = os.urandom(8).hex()

    def check_state(enabled):
        data = tomllib.loads(config.read_text(encoding="utf-8"))
        interface = data.get("interface", {})
        if args.tap_guid or args.tun_guid:
            expected = str(args.tap_guid or args.tun_guid).upper()
            kind = 6 if args.tap_guid else 53
            matches = interface.get("kind") == kind and interface.get("guid") == expected
        else:
            expected, matches = GUID, interface == INTERFACE
        if (
            data["enabled"] is not enabled
            or not matches
            or [Path(a["path"]) for a in data["apps"]] != [probe]
        ):
            raise ValueError("Expected only the designated test image and test interface")
        state = tomllib.loads(command(ctl, "snapshot"))
        if (
            state["enabled"] != enabled
            or state["interface"]["guid"] != expected
            or state["granted"]
            or state["waiting"] != ([0] if enabled else [])
        ):
            raise ValueError("Unexpected live service state")

    def command(*params):
        result = subprocess.run(params, stdout=subprocess.PIPE, timeout=50, check=True)
        text = result.stdout.decode("utf-8", errors="replace")
        with (out / "commands.txt").open("a", encoding="utf-8") as f:
            print(time.time(), *params, text, file=f)
        return text

    def marker(seq, event):
        # An unprotected signal on the control port marks the receiver's own timeline.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            timestamp = time.time()
            s.sendto(f"TL1 mark-{run} fresh 000000000000 {seq}\n".encode(), (host, 43444))
        record = json.dumps({"time": timestamp, "event": event, "seq": seq, "run": run})
        print(record, flush=True)
        with (out / "timeline.jsonl").open("a", encoding="ascii") as f:
            print(record, file=f)

    check_state(False)
    command(ctl, "check-clean")
    children = []
    for name, exe, switches in (("control", control, ["--control"]), ("client", probe, [])):
        with (out / f"{name}.jsonl").open("xb") as log, (out / f"{name}.err").open("xb") as err:
            children.append(
                subprocess.Popen(
                    [
                        exe,
                        "-B",
                        lab / "traffic.py",
                        "probe",
                        host,
                        args.cert,
                        run,
                        "--seconds",
                        "60",
                        "--tcp-interval",
                        str(args.tcp_interval if name == "client" else 0.2),
                        *switches,
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=err,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                )
            )
    time.sleep(9)
    for name, exe, child in zip(("control", "client"), (control, probe), children):
        with (out / f"{name}.jsonl").open(encoding="utf-8") as f:
            header = json.loads(f.readline())
        if (
            child.poll() is not None
            or child.pid != header["pid"]
            or Path(header["executable"]) != exe
        ):
            raise RuntimeError("Unexpected socket-owner executable or PID")
    marker(0, "before-enable")
    command(ctl, "enable")
    marker(1, "enabled")
    check_state(True)
    time.sleep(7)
    marker(2, "before-loss-test")
    ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    command(
        ps,
        "-NoProfile",
        "-NonInteractive",
        "-File",
        lab / "Test-ServiceLoss.ps1",
        "-ApplicationCount",
        "1",
        "-Seconds",
        "15",
        *(["-SimulateCrash"] if args.crash else []),
    )
    marker(3, "service-restarted")
    check_state(True)
    time.sleep(6)
    check_state(True)
    marker(4, "before-disable")
    command(ctl, "disable")
    marker(5, "disabled")
    command(ctl, "check-clean")
    check_state(False)
    for child in children:
        result = child.wait(timeout=95)
        with (out / "commands.txt").open("a", encoding="utf-8") as f:
            print(time.time(), "probe-exit", child.pid, result, file=f)
        if result != 0:
            raise RuntimeError("Traffic generator failed")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("host")
    for name in ("probe", "control", "cert", "output"):
        p.add_argument(name, type=Path)
    p.add_argument(
        "--crash", action="store_true", help="Crash only the verified TunnelLatch service"
    )
    group = p.add_mutually_exclusive_group()
    group.add_argument(
        "--tap-guid", type=uuid.UUID, help="Require the specified TAP and IPv4 grant"
    )
    group.add_argument(
        "--tun-guid", type=uuid.UUID, help="Require the specified TUN and IPv4 grant"
    )
    p.add_argument(
        "--tcp-interval",
        type=float,
        choices=(0.2, 1.0),
        default=0.2,
        help="Also test a low-rate persistent TCP stream across the enable boundary",
    )
    main(p.parse_args())

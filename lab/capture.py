"""Narrow, non-promiscuous Npcap collector for the controlled test endpoint."""

import argparse
import ctypes as c
import hashlib
import ipaddress
import json
import os
import time
import uuid
from pathlib import Path


class Program(c.Structure):
    _fields_ = [("length", c.c_uint), ("instructions", c.c_void_p)]


def library():
    dll = c.CDLL(str(Path(os.environ["SystemRoot"]) / "System32/Npcap/wpcap.dll"))
    p, s, i = c.c_void_p, c.c_char_p, c.c_int
    signatures = {
        "open_live": (p, s, i, i, i, s),
        "close": (None, p),
        "geterr": (s, p),
        "setnonblock": (i, p, i, s),
        "compile": (i, p, p, s, i, c.c_uint),
        "setfilter": (i, p, p),
        "freecode": (None, p),
        "dump_open": (p, p, s),
        "dump_close": (None, p),
        "dump": (None, p, p, p),
        "dump_flush": (i, p),
        "stats": (i, p, p),
        "next_ex": (i, p, p, p),
    }
    for name, (result, *args) in signatures.items():
        fn = getattr(dll, "pcap_" + name)
        fn.restype, fn.argtypes = result, args
    return dll


def capture(device, host, base, seconds, output, *, ready=None):
    host = str(ipaddress.ip_address(host))
    if not (1024 <= base <= 65530 and 0 < seconds <= 86400):
        raise ValueError("invalid port range or duration")
    bpf = f"dst host {host} and (tcp or udp) and dst portrange {base}-{base + 5}"
    return collect(device, bpf, seconds, output, ready=ready, host=host, base=base)


def collect(device, bpf, seconds, output, *, ready=None, **scope):
    if device != "Loopback":
        device = "{" + str(uuid.UUID(device)).upper() + "}"
    output = Path(output)
    output.parent.mkdir(exist_ok=True, parents=True)
    meta = output.with_suffix(".json")
    if output.exists() or meta.exists() or output.suffix != ".pcap":
        raise ValueError("choose a new .pcap path")
    api = library()
    err = c.create_string_buffer(256)
    h = api.pcap_open_live((r"\Device\NPF_" + device).encode(), 65535, 0, 30, err)
    if not h:
        raise OSError(err.value)
    count = 0
    try:
        program = Program()
        if api.pcap_compile(h, c.byref(program), bpf.encode(), 1, 0xFFFFFFFF):
            raise OSError(api.pcap_geterr(h))
        try:
            if api.pcap_setfilter(h, c.byref(program)):
                raise OSError(api.pcap_geterr(h))
        finally:
            api.pcap_freecode(c.byref(program))
        if api.pcap_setnonblock(h, 1, err):
            raise OSError(err.value)
        writer = api.pcap_dump_open(h, str(output).encode("mbcs"))
        if not writer:
            raise OSError(api.pcap_geterr(h))
        try:
            start = time.time()
            until = time.monotonic() + seconds
            print(f"READY {device} {start} {bpf}", flush=True)
            if ready is not None:
                ready.set()
            header, data = c.c_void_p(), c.c_void_p()
            while time.monotonic() < until:
                rc = api.pcap_next_ex(h, c.byref(header), c.byref(data))
                if rc == 1:
                    api.pcap_dump(writer, header, data)
                    count += 1
                elif rc == 0:
                    time.sleep(0.005)
                else:
                    raise OSError(api.pcap_geterr(h))
            end = time.time()
            stats = (c.c_uint * 64)()
            if api.pcap_stats(h, stats) or api.pcap_dump_flush(writer):
                raise OSError("statistics or capture flush failed")
        finally:
            api.pcap_dump_close(writer)
    finally:
        api.pcap_close(h)
    with output.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    info = dict(
        device=device,
        **scope,
        start=start,
        end=end,
        packets=count,
        dropped=stats[1],
        if_dropped=stats[2],
        sha256=digest,
        filter=bpf,
    )
    meta.write_text(json.dumps(info, indent=2), encoding="utf-8")
    print(json.dumps(info))
    return info


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("device", help="physical interface GUID or Loopback")
    parser.add_argument("host", help="controlled server IP literal")
    parser.add_argument("output", type=Path)
    parser.add_argument("--base", type=int, default=43440)
    parser.add_argument("--seconds", type=float, default=120)
    capture(**vars(parser.parse_args()))

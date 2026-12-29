"""Observe one IPv4 HTTPS/QUIC endpoint during an external tunnel transition."""

import argparse
import http.client
import ipaddress
import json
import os
import select
import socket
import ssl
import struct
import sys
import threading
import time

import certifi
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, PingAcknowledged

from https_keepalive import head

lock = threading.Lock()


def record(event, port, **data):
    with lock:
        print(json.dumps(dict(time=time.time(), event=event, port=port, **data)), flush=True)


def bind(sock, port):
    source = "0.0.0.0"
    if args.pin:
        index, source = args.pin
        # Windows IP_UNICAST_IF expects a network-order interface index.
        sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", int(index)))
    sock.bind((source, port))


def tcp(port, persistent):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.settimeout(2.8)
        bind(raw, port)
        record("tcp-connect", port)
        raw.connect(peer)
        with context.wrap_socket(raw, server_hostname=args.hostname) as tls:
            while True:
                record("head", port, source=tls.getsockname()[0])
                code, closed = head(tls, args.hostname)
                record("response", port, status=code, close=closed)
                if closed or not persistent or time.monotonic() + 4 >= until:
                    break
                time.sleep(4)


def quic(port, persistent):
    cfg = QuicConfiguration(
        is_client=True,
        alpn_protocols=["h3"],
        server_name=args.hostname,
        idle_timeout=45,
        verify_mode=ssl.CERT_REQUIRED,
    )
    q = QuicConnection(configuration=cfg)
    ack = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        bind(sock, port)
        now = time.monotonic()
        end = until if persistent else min(until, now + 2.8)
        q.connect(peer, now)
        next_ping = end
        stop = False
        while True:
            now = time.monotonic()
            if stop or now >= end:
                q.close()
            else:
                timer = q.get_timer()
                if timer is not None and now >= timer:
                    q.handle_timer(now)
                if now >= next_ping:
                    ack += 1
                    q.send_ping(ack)
                    next_ping = now + 1.0
            while (event := q.next_event()) is not None:
                if isinstance(event, HandshakeCompleted):
                    record("quic-connected", port, alpn=event.alpn_protocol)
                    q.send_ping(0)
                    next_ping = now + 1.0
                elif isinstance(event, PingAcknowledged):
                    record("pong", port, seq=event.uid)
                    stop = not persistent
                elif isinstance(event, ConnectionTerminated):
                    record("quic-closed", port, code=event.error_code, reason=event.reason_phrase)
                    return
            for data, addr in q.datagrams_to_send(now):
                if addr != peer:
                    raise ValueError("unexpected peer")
                record("udp-attempt", port, size=len(data))
                try:
                    sock.sendto(data, peer)
                except OSError as exc:
                    record("udp-error", port, errno=exc.errno)
            if now >= end or stop:
                return
            wake = min(q.get_timer() or end, next_ping, end)
            if select.select([sock], [], [], max(0, wake - time.monotonic()))[0]:
                data, addr = sock.recvfrom(65535)
                if addr == peer:
                    q.receive_datagram(data, addr, time.monotonic())


def run(test, port, persistent):
    while time.monotonic() < until:
        start = time.monotonic()
        try:
            test(port, persistent)
        except (OSError, http.client.HTTPException) as exc:
            record("error", port, reason=repr(exc))
        if persistent:
            return
        port += 1
        time.sleep(max(0, min(until, start + 5) - time.monotonic()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostname")
    parser.add_argument("address", type=ipaddress.IPv4Address)
    parser.add_argument("base", type=int)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument(
        "--pin",
        nargs=2,
        metavar=("IF_INDEX", "SOURCE_IPV4"),
        help="Windows only, restrict the probe's own sockets for online diagnostics",
    )
    args = parser.parse_args()
    if args.pin:
        if sys.platform != "win32" or not 0 < int(args.pin[0]) <= 0xFFFFFFFF:
            parser.error("invalid Windows interface index")
        if ipaddress.IPv4Address(args.pin[1]).is_unspecified:
            parser.error("provide the tunnel's IPv4 address")
    if (
        not 1024 <= args.base <= 65436
        or not 4 <= args.seconds <= 180
        or not args.hostname
        or not args.hostname.isascii()
        or not all(c.isalnum() or c in ".-" for c in args.hostname)
    ):
        parser.error("invalid arguments")
    peer = (str(args.address), 443)
    context = ssl.create_default_context()
    context.load_verify_locations(certifi.where())
    until = time.monotonic() + args.seconds
    record("start", args.base, pid=os.getpid(), path=sys.executable, peer=peer, pin=args.pin)
    workers = [
        threading.Thread(target=run, args=(test, args.base + offset, old))
        for test, offset, old in [
            (tcp, 0, True),
            (quic, 1, True),
            (tcp, 10, False),
            (quic, 55, False),
        ]
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    record("finished", args.base)

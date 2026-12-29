"""Controlled TCP, UDP and QUIC DATAGRAM receiver and traffic generator."""

import argparse
import asyncio
import contextlib
import datetime as dt
import faulthandler
import ipaddress
import json
import os
import re
import socket
import sys
import time
import uuid
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import DatagramFrameReceived
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

PROTOCOLS = ("tcp", "udp", "quic")
ALPN = ["tunnellatch-lab/1"]


def emit(kind, **fields):
    print(json.dumps(dict(time=time.time(), event=kind, **fields)), flush=True)


def certificate(cert, key):
    private = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tl-lab.invalid")])
    now = dt.datetime.now(dt.UTC)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("tl-lab.invalid")]), False)
        .sign(private, hashes.SHA256())
    )
    with open(key, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as f:
        f.write(
            private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    with open(cert, "xb") as f:
        f.write(leaf.public_bytes(serialization.Encoding.PEM))


def receive(data, proto, peer, port):
    match = re.fullmatch(rb"TL1 ([\w\-]{1,64}) (sticky|fresh) ([a-f0-9]{12}) (\d{1,12})\n", data)
    if match:
        run, mode, connection, seq = (s.decode("ascii") for s in match.groups())
        emit(
            "received",
            proto=proto,
            peer=peer[0],
            source_port=peer[1],
            port=port,
            run=run,
            mode=mode,
            connection=connection,
            seq=int(seq),
        )


async def tcp_receive(reader, writer, port):
    try:
        while data := await asyncio.wait_for(reader.readline(), 60):
            receive(data, "tcp", writer.get_extra_info("peername"), port)
    except (TimeoutError, OSError, ValueError):
        pass
    finally:
        writer.close()


class UdpReceiver(asyncio.DatagramProtocol):
    def __init__(self, port):
        self.port = port

    def datagram_received(self, data, addr):
        receive(data, "udp", addr, self.port)


class QuicReceiver(QuicConnectionProtocol):
    def __init__(self, *args, port, **kwargs):
        super().__init__(*args, **kwargs)
        self.port = port

    def datagram_received(self, data, addr):
        self.source = addr
        super().datagram_received(data, addr)

    def quic_event_received(self, event):
        if isinstance(event, DatagramFrameReceived):
            receive(event.data, "quic", self.source, self.port)
        else:
            super().quic_event_received(event)


class QuicProbe(QuicConnectionProtocol):
    async def wait_connected(self):
        # A deadline cancels the outer wait. Let aioquic finish the outstanding
        # handshake on close and collect its expected ConnectionError.
        pending = asyncio.create_task(super().wait_connected())
        try:
            await asyncio.shield(pending)
        except asyncio.CancelledError:
            self.close()
            with contextlib.suppress(ConnectionError):
                await pending
            raise


def quic_config(client):
    return QuicConfiguration(
        is_client=client, alpn_protocols=ALPN, max_datagram_frame_size=1200, idle_timeout=8
    )


async def server(args):
    cfg = quic_config(False)
    cfg.load_cert_chain(args.cert, args.key)
    loop = asyncio.get_running_loop()
    with contextlib.ExitStack() as stack:
        for base in (args.base, args.base + 3):
            tcp = await asyncio.start_server(
                lambda r, w, p=base: tcp_receive(r, w, p), args.host, base, limit=256
            )
            stack.callback(tcp.close)
            udp, _ = await loop.create_datagram_endpoint(
                lambda p=base + 1: UdpReceiver(p), local_addr=(args.host, base + 1)
            )
            stack.callback(udp.close)
            quic = await serve(
                args.host,
                base + 2,
                configuration=cfg,
                create_protocol=lambda *a, p=base + 2, **kw: QuicReceiver(*a, port=p, **kw),
            )
            stack.callback(quic.close)
        emit("ready", host=args.host, base=args.base)
        await asyncio.sleep(args.seconds)
    emit("finished")


@contextlib.asynccontextmanager
async def bound_quic(host, port, cfg, local):
    connection = QuicConnection(configuration=cfg)
    transport, protocol = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: QuicProbe(connection), local_addr=local
    )
    try:
        protocol.connect((host, port, 0, 0) if ":" in host else (host, port))
        await protocol.wait_connected()
        yield protocol
    finally:
        protocol.close()
        await protocol.wait_closed()
        transport.close()


@contextlib.asynccontextmanager
async def channel(proto, host, port, cfg, source):
    local = (source, 0) if source else None
    if proto == "tcp":
        _, writer = await asyncio.open_connection(host, port, local_addr=local)
        try:

            async def write(data):
                writer.write(data)
                await writer.drain()

            yield write
        finally:
            writer.close()
    elif proto == "udp":
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            if local:
                sock.bind(local)
            # UDP connect selects a peer without a handshake. Avoid the Windows
            # Proactor ConnectEx path, which can fail with 10022 on IPv6 UDP.
            sock.connect((host, port))
            sock.setblocking(False)

            async def write(data):
                if sock.send(data) != len(data):
                    raise OSError("short datagram")

            yield write
    else:
        quic = (
            bound_quic(host, port, cfg, local)
            if local
            else connect(host, port, configuration=cfg, create_protocol=QuicProbe)
        )
        async with quic as protocol:

            async def write(data):
                if protocol._quic._close_event is not None:
                    raise ConnectionError("QUIC closed")
                protocol._quic.send_datagram_frame(data)
                protocol.transmit()

            yield write


async def stream(args, proto, mode, cfg, until):
    port = args.base + (3 if args.control else 0) + PROTOCOLS.index(proto)
    while time.monotonic() < until:
        ident = uuid.uuid4().hex[:12]
        fields = {"proto": proto, "mode": mode, "run": args.run, "port": port, "connection": ident}
        emit("attempt", **fields)
        try:
            async with contextlib.AsyncExitStack() as stack:
                async with asyncio.timeout(2):
                    write = await stack.enter_async_context(
                        channel(proto, args.host, port, cfg, args.bind)
                    )
                seq = 0
                while time.monotonic() < until:
                    line = f"TL1 {args.run} {mode} {ident} {seq}\n".encode("ascii")
                    emit("send", seq=seq, **fields)
                    async with asyncio.timeout(1):
                        await write(line)
                    seq += 1
                    if mode == "fresh":
                        break
                    await asyncio.sleep(args.tcp_interval if proto == "tcp" else 0.2)
        except (TimeoutError, OSError, ConnectionError, ValueError) as error:
            emit("error", reason=repr(error), **fields)
        await asyncio.sleep(0.7 if mode == "fresh" else 0.2)


async def probe(args):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", args.run):
        raise ValueError("invalid run ID")
    if args.bind:
        ip = ipaddress.ip_address(args.bind)
        if (
            ip.is_unspecified
            or ip.is_multicast
            or ip.version != ipaddress.ip_address(args.host).version
        ):
            raise ValueError("bind must name one local address in the server's address family")
    cfg = quic_config(True)
    cfg.server_name = "tl-lab.invalid"
    cfg.load_verify_locations(cafile=args.cert)
    emit(
        "start",
        run=args.run,
        pid=os.getpid(),
        executable=sys.executable,
        host=args.host,
        base=args.base,
        control=args.control,
        bind=args.bind,
    )
    until = time.monotonic() + args.seconds
    await asyncio.gather(
        *(stream(args, p, mode, cfg, until) for p in PROTOCOLS for mode in ("sticky", "fresh"))
    )
    if sys.platform == "win32":
        # The loop's socketpair can be revoked along with real flows. A local
        # timer lets shutdown_default_executor see its cross-thread completion
        # even if the normal socket wakeup is lost. Only active during teardown.
        loop = asyncio.get_running_loop()

        def wake():
            loop.call_later(0.5, wake)

        wake()
        faulthandler.dump_traceback_later(8)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(required=True, dest="action")
    gen = sub.add_parser("cert")
    gen.add_argument("cert", type=Path)
    gen.add_argument("key", type=Path)
    for role in ("server", "probe"):
        p = sub.add_parser(role)
        p.add_argument("host", type=lambda h: str(ipaddress.ip_address(h)))
        p.add_argument("cert", type=str)
        p.add_argument("--base", type=int, default=43440)
        p.add_argument("--seconds", type=int, default=120)
        if role == "server":
            p.add_argument("key")
        else:
            p.add_argument("run")
            p.add_argument("--control", action="store_true")
            p.add_argument(
                "--bind",
                type=lambda h: str(ipaddress.ip_address(h)),
                help="bind only these test sockets to a local source address",
            )
            p.add_argument(
                "--tcp-interval",
                type=float,
                choices=(0.2, 1.0),
                default=0.2,
                help="Seconds between writes on the persistent TCP socket",
            )
    args = parser.parse_args()
    if args.action == "cert":
        certificate(args.cert, args.key)
    else:
        if not (1024 <= args.base <= 65530 and 1 <= args.seconds <= 86400):
            parser.error("invalid port or duration")

        # Use the socket selector for reproducible Winsock connect errors.
        def socket_loop():
            loop = asyncio.SelectorEventLoop()
            asyncio.set_event_loop(loop)
            return loop

        with asyncio.Runner(
            loop_factory=socket_loop if sys.platform == "win32" else None
        ) as runner:
            runner.run(server(args) if args.action == "server" else probe(args))
        if args.action == "probe":
            emit("finished", run=args.run)

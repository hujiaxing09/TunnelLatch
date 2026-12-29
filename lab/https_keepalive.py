"""Send HEAD requests over one verified TLS socket before and after a manual fault."""

import argparse
import http.client
import ipaddress
import json
import socket
import ssl
import time


def emit(event, **fields):
    print(json.dumps(dict(time=time.time(), event=event, **fields)), flush=True)


def head(sock, hostname):
    # No automatic reconnect, DNS lookup, proxy fallback or redirects.
    sock.sendall(
        f"HEAD / HTTP/1.1\r\nHost: {hostname}\r\nConnection: keep-alive\r\n\r\n".encode("ascii")
    )
    with http.client.HTTPResponse(sock, method="HEAD") as response:
        response.begin()
        response.read()
        return response.status, response.will_close


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostname", help="test site's certificate DNS name")
    parser.add_argument("address", type=ipaddress.IPv4Address)
    parser.add_argument("source_port", type=int)
    args = parser.parse_args()
    hostname = args.hostname
    if (
        not hostname.isascii()
        or not all(c.isalnum() or c in ".-" for c in hostname)
        or not hostname
        or not 1024 <= args.source_port <= 65535
    ):
        parser.error("invalid test hostname or source port")
    context = ssl.create_default_context()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.settimeout(6)
        raw.bind(("0.0.0.0", args.source_port))
        raw.connect((str(args.address), 443))
        with context.wrap_socket(raw, server_hostname=hostname) as sock:
            for _ in range(2):
                status, closed = head(sock, hostname)
                emit("baseline", local=sock.getsockname(), peer=sock.getpeername(), status=status)
                if closed or not 200 <= status < 400:
                    raise RuntimeError("Need a working HTTP/1.1 keep-alive endpoint")
            emit("ready", instruction="Apply fault, then send Enter promptly")
            input()
            emit("retry")
            try:
                status, _ = head(sock, hostname)
            except (OSError, http.client.HTTPException) as exc:
                emit("interrupted", error=repr(exc))
            else:
                emit("response_after_fault", status=status)
                raise SystemExit(1)


if __name__ == "__main__":
    main()

"""A real TUN adapter (Wintun) without a network behind it.

Answers every TCP connection itself, so a program that connects through this
adapter succeeds and one that is not let through does not. Nothing is forwarded.
Usage: tun.py <folder with the wintun bin directory> <adapter GUID>
"""

import ctypes
import platform
import struct
import sys
import uuid
from ctypes import wintypes
from pathlib import Path


def checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def answer(packet: bytes) -> bytes | None:
    if len(packet) < 40 or packet[0] >> 4 != 4 or packet[9] != 6:
        return None
    start = (packet[0] & 15) * 4
    source, target = packet[12:16], packet[16:20]
    sport, dport, seq, ack, offset, flags = struct.unpack("!HHIIBB", packet[start : start + 14])
    size = len(packet) - start - (offset >> 4) * 4
    if flags & 0x02:
        reply, number, ack = 0x12, 1000, seq + 1  # SYN, ACK
    elif flags & 0x01:
        reply, number, ack = 0x14, ack, seq + size + 1  # RST, ACK
    else:
        return None
    ack &= 0xFFFFFFFF
    fields = (dport, sport, number, ack, 0x50, reply, 0xFFFF)
    tcp = struct.pack("!HHIIBBHHH", *fields, 0, 0)
    pseudo = target + source + struct.pack("!BBH", 0, 6, len(tcp))
    tcp = struct.pack("!HHIIBBHHH", *fields, checksum(pseudo + tcp), 0)
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0) + target + source
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + tcp


def main() -> None:
    machine = platform.machine().lower()
    library = Path(sys.argv[1]) / "bin" / machine / "wintun.dll"
    wintun = ctypes.WinDLL(str(library), use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    pointer = ctypes.c_void_p
    for name, result, arguments in (
        ("WintunCreateAdapter", pointer, (wintypes.LPCWSTR, wintypes.LPCWSTR, pointer)),
        ("WintunStartSession", pointer, (pointer, wintypes.DWORD)),
        ("WintunGetReadWaitEvent", pointer, (pointer,)),
        ("WintunReceivePacket", pointer, (pointer, ctypes.POINTER(wintypes.DWORD))),
        ("WintunReleaseReceivePacket", None, (pointer, pointer)),
        ("WintunAllocateSendPacket", pointer, (pointer, wintypes.DWORD)),
        ("WintunSendPacket", None, (pointer, pointer)),
    ):
        function = getattr(wintun, name)
        function.restype, function.argtypes = result, arguments
    kernel.WaitForSingleObject.argtypes = (pointer, wintypes.DWORD)

    guid = ctypes.create_string_buffer(uuid.UUID(sys.argv[2]).bytes_le)
    adapter = wintun.WintunCreateAdapter("TLTun", "TunnelLatch lab", guid)
    session = adapter and wintun.WintunStartSession(adapter, 0x400000)
    if not session:
        raise ctypes.WinError(ctypes.get_last_error())
    print("ready", flush=True)
    event = wintun.WintunGetReadWaitEvent(session)
    size = wintypes.DWORD()
    while True:
        received = wintun.WintunReceivePacket(session, ctypes.byref(size))
        if not received:
            kernel.WaitForSingleObject(event, 1000)
            continue
        packet = ctypes.string_at(received, size.value)
        wintun.WintunReleaseReceivePacket(session, received)
        reply = answer(packet)
        if reply:
            buffer = wintun.WintunAllocateSendPacket(session, len(reply))
            if buffer:
                ctypes.memmove(buffer, reply, len(reply))
                wintun.WintunSendPacket(session, buffer)


if __name__ == "__main__":
    main()

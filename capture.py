"""capture.py: where the frames come from: a capture file, or this computer's network.

A pcap file (the classic format that tcpdump writes and Wireshark can save) is a 24-byte file header, then
for every frame a 16-byte record header and the bytes the capture kept:

    file header    magic number (4 bytes), version (2 + 2), time zone (4), accuracy (4), snap length (4),
                   link type (4): 1 for Ethernet frames, 101 for raw IP packets
    record header  seconds (4), microseconds or nanoseconds (4), bytes kept (4), length on the wire (4)

The magic number tells the byte order of the numbers, and whether the times count micro- or nanoseconds.

Done for you: Record, PcapFile, PcapWriter, local_ip(), open_live() and close_live(). Yours: TODO 6,
listen(). Run "python check.py" after it.
"""
from __future__ import annotations

import socket
import struct
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from packets import LINK_ETHERNET, LINK_RAW

MAGIC = {b'\xd4\xc3\xb2\xa1': ('<', 1_000_000), b'\xa1\xb2\xc3\xd4': ('>', 1_000_000),
         b'\x4d\x3c\xb2\xa1': ('<', 1_000_000_000), b'\xa1\xb2\x3c\x4d': ('>', 1_000_000_000)}
PCAPNG = b'\x0a\x0d\x0d\x0a'
LINK_NAMES = {LINK_ETHERNET: 'Ethernet frames', LINK_RAW: 'IPv4 packets with no Ethernet header'}
BUFFER_SIZE = 65_535 + 18       # the longest IPv4 packet, plus an Ethernet header with a VLAN tag


class NotPcap(ValueError):
    """The file is not a pcap capture that Packet Lens can read."""


@dataclass
class Record:
    time: float         # seconds since 1 January 1970 (UTC)
    data: bytes         # the bytes the capture kept
    length: int         # the frame's length on the wire: more than len(data) when the capture cut it


class PcapFile:
    """A pcap file, read one record at a time: for record in PcapFile('data/office.pcap'): ..."""

    def __init__(self, path):
        self.path = Path(path)
        with open(self.path, 'rb') as f:
            head = f.read(24)
        where = self.path.as_posix()
        if head[:4] == PCAPNG:
            raise NotPcap(f'{where} is a pcapng file. Open it in Wireshark, choose File > Save As, pick the '
                          'type "Wireshark/tcpdump/... - pcap", and read that copy')
        if len(head) < 24 or head[:4] not in MAGIC:
            raise NotPcap(f'{where} is not a pcap capture file')
        self.order, self.ticks = MAGIC[head[:4]]
        self.snaplen, link = struct.unpack(self.order + 'II', head[16:24])
        self.linktype = link & 0x0FFFFFFF               # the top 4 bits can hold other flags
        if self.linktype not in LINK_NAMES:
            raise NotPcap(f'{where} holds link type {self.linktype}; Packet Lens reads Ethernet frames (1) and '
                          'raw IP packets (101)')
        self.cut_off = False                            # True once the file ends in the middle of a record

    def __iter__(self) -> Iterator[Record]:
        with open(self.path, 'rb') as f:
            f.seek(24)
            while head := f.read(16):
                if len(head) < 16:
                    self.cut_off = True
                    return
                secs, ticks, kept, length = struct.unpack(self.order + 'IIII', head)
                if kept > 262_144:                      # more than any capture keeps: the file is damaged
                    raise NotPcap(f'{self.path.as_posix()} has a record of {kept:,} bytes: the file is damaged')
                data = f.read(kept)
                if len(data) < kept:
                    self.cut_off = True
                    return
                yield Record(secs + ticks / self.ticks, data, length)


class PcapWriter:
    """Save frames as a pcap file that Wireshark and tcpdump open, one at a time, so that a capture stopped
    with Ctrl+C still leaves a whole file:  with PcapWriter('my.pcap', linktype) as w: w.write(t, data)"""

    def __init__(self, path, linktype: int, snaplen: int = 262_144):
        self.file = open(path, 'wb')
        self.file.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype))
        self.count = 0

    def write(self, when: float, data: bytes, length: int | None = None) -> None:
        secs, micros = divmod(round(when * 1_000_000), 1_000_000)
        self.file.write(struct.pack('<IIII', secs, micros, len(data), len(data) if length is None else length))
        self.file.write(data)
        self.count += 1

    def close(self) -> None:
        self.file.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def local_ip() -> str:
    """This computer's address on its main network. Connecting a UDP socket sends nothing: it only makes
    the system choose the address it would send from. 192.0.2.1 is kept for documentation (RFC 5737)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(('192.0.2.1', 9))
        return s.getsockname()[0]


def open_live(interface: str | None = None) -> tuple[socket.socket, int, str]:
    """A raw socket that receives the packets this computer sends and receives. Returns (sock, linktype,
    where); close it with close_live(sock). It needs administrator rights: a terminal opened with Run as
    administrator on Windows, or sudo on Linux. Without them, PermissionError.
    - Linux: an AF_PACKET socket gets whole Ethernet frames of every protocol (0x0003 is ETH_P_ALL), from
      every interface, or from one if interface names it, such as 'eth0' or 'wlan0'.
    - Windows: an IPv4 raw socket bound to one address (interface, or local_ip()) with SIO_RCVALL turned
      on gets every IPv4 packet in and out of that address, starting at the IP header: no Ethernet header,
      no ARP, no IPv6.
    - macOS cannot give these packets to a raw socket: capture with tcpdump instead, and read the file."""
    if sys.platform.startswith('linux'):
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        if interface:
            sock.bind((interface, 0))
        return sock, LINK_ETHERNET, f'interface {interface}' if interface else 'every interface'
    if sys.platform == 'win32':
        host = interface or local_ip()
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        try:
            sock.bind((host, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)      # hand over the IP header too
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)             # every packet, not only replies
        except OSError:
            sock.close()
            raise
        return sock, LINK_RAW, f'{host} (IPv4 packets only)'
    raise OSError('Live capture works on Windows and Linux. On macOS, capture with tcpdump, which comes with '
                  'it: sudo tcpdump -i en0 -w my-capture.pcap (Ctrl+C to stop), then: python sniff.py '
                  'my-capture.pcap')


def close_live(sock: socket.socket) -> None:
    if sys.platform == 'win32':
        try:
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        except OSError:
            pass
    sock.close()


# ------------------------------------------------------------------------------ TODO 6: the listening loop
def listen(sock, seconds: float | None = None, count: int | None = None, clock=time.monotonic,
           now=time.time) -> Iterator[tuple[float, bytes]]:
    """Receive packets from a raw socket and yield each one as (now(), data), until count packets have come
    (when count is given) or seconds have passed on clock() (when seconds is given); with neither, until
    Ctrl+C. First give the socket a short timeout, sock.settimeout(0.5): recv() then gives up after half a
    second of quiet by raising socket.timeout (the same as TimeoutError), so the loop can check the time and
    listen again instead of waiting for ever. Read with sock.recv(BUFFER_SIZE)."""
    sock.settimeout(0.5)

    received = 0
    start = clock()

    try:
        while count is None or received < count:
            if seconds is not None and clock() - start >= seconds:
                break

            try:
                data = sock.recv(BUFFER_SIZE)
            except socket.timeout:
                continue
            except TimeoutError:
                continue

            timestamp = now()
            received += 1

            yield timestamp, data

    except KeyboardInterrupt:
        return
"""check.py: checks your code the way a reviewer would.

    python check.py

Each line says PASS or FAIL, and a FAIL line says what came back instead. It loads your files fresh every
time, so run it after each TODO. Checks that write files work in a temporary copy of the practice data,
so your own files stay as they are. You do not need to change this file.
"""
from __future__ import annotations

import builtins
import contextlib
import getpass
import importlib
import io
import os
import re
import shutil
import sys
import tempfile
import threading
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True          # no __pycache__ folders from the checks
OUT = sys.stdout                         # the terminal: your code's own prints are hidden during a check
LIMIT = 30                               # seconds one check may take
CHECKS: list[tuple[str, object]] = []
results: list[bool] = []


def no_typing(*args, **kwargs):
    raise EOFError('check.py cannot type into input() or getpass(): call them only inside main()')


builtins.input = no_typing
getpass.getpass = no_typing


class Skip(Exception):
    pass


class TooSlow(Exception):
    """A check ran past LIMIT (not Python's TimeoutError, which your own code may raise)."""


def check(name: str):
    """Register a check. Checks run in the order they are written."""
    def register(fn):
        CHECKS.append((name, fn))
        return fn
    return register


def expect(condition, message: str):
    if not condition:
        raise AssertionError(message)


def needs(value, what: str):
    if value is None:
        raise Skip(f'skipped: {what} did not work, so this cannot be tested yet')
    return value


def load(name: str):
    """Import one of your files fresh, so every check sees your latest code."""
    for loaded in [m for m in sys.modules if m == name or m.startswith(name + '.')]:
        del sys.modules[loaded]
    importlib.invalidate_caches()
    return importlib.import_module(name)


def workdir() -> Path:
    """A fresh temporary folder with a copy of data/, for checks that write files."""
    folder = Path(tempfile.mkdtemp(prefix='check-'))
    if (HERE / 'data').is_dir():
        shutil.copytree(HERE / 'data', folder / 'data')
    return folder


def short(value, size: int = 70) -> str:
    text = repr(value)
    return text if len(text) <= size else text[:size - 3] + '...'


def not_installed(err: BaseException) -> bool:
    """True when err is a missing package that requirements.txt lists (so pip install is the fix)."""
    path = HERE / 'requirements.txt'
    if not isinstance(err, ModuleNotFoundError) or not err.name or not path.exists():
        return False
    listed = {re.split(r'[<>=!~;\[\s]', line.strip(), maxsplit=1)[0].lower().replace('-', '_')
              for line in path.read_text(encoding='utf-8').splitlines() if line.strip() and line[0] != '#'}
    return err.name.split('.')[0].lower() in listed


def explain(err: BaseException) -> str:
    if isinstance(err, NotImplementedError):
        return f'not written yet: {err}' if str(err) else 'not written yet'
    if isinstance(err, (AssertionError, Skip, TooSlow)):
        return str(err)
    if not_installed(err):
        return f'{err}: turn on .venv, then run pip install -r requirements.txt'
    if isinstance(err, SyntaxError) and err.filename:
        return f'SyntaxError: {err.msg} ({Path(err.filename).name}, line {err.lineno})'
    frames = [f for f in traceback.extract_tb(err.__traceback__)
              if Path(f.filename).resolve().parent == HERE and Path(f.filename).name != 'check.py']
    where = f' ({Path(frames[-1].filename).name}, line {frames[-1].lineno})' if frames else ''
    return f'{type(err).__name__}: {err}{where}'


def run_one(fn) -> BaseException | None:
    """Run one check with a time limit."""
    outcome: list[BaseException | None] = []

    def target():
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                fn()
            outcome.append(None)
        except BaseException as err:  # noqa: BLE001  (a check reports every kind of error)
            outcome.append(err)

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(LIMIT)
    if worker.is_alive():
        return TooSlow(f'still running after {LIMIT} seconds: look for a loop that never ends')
    return outcome[0]


def say(text: str = ''):
    OUT.write(text + '\n')


# ---------------------------------------------------------------- the checks for this task
import hashlib
import socket
import struct
from collections import Counter

DATA = HERE / 'data'
SHA = {'office.pcap': '04e443fa1a9b77eedb5bda47297c653f6c766e058988a30b32ea32060dd1ad83',
       'raw-ip.pcap': 'b7086e9c58ca0081218a5ec36f502ac65457f6438827069709657476f39f7848'}
START = 1_794_977_100.0                 # 18 November 2026, 04:45:00 UTC: the first frame of office.pcap


def frames(name: str = 'office.pcap') -> list[tuple[float, bytes, int]]:
    """The records of a practice capture, read here without capture.py: (time, kept bytes, length)."""
    raw = (DATA / name).read_bytes()
    out, pos = [], 24
    while pos < len(raw):
        secs, micros, kept, length = struct.unpack('<IIII', raw[pos:pos + 16])
        out.append((secs + micros / 1e6, raw[pos + 16:pos + 16 + kept], length))
        pos += 16 + kept
    return out


def frame(n: int) -> bytes:
    """Frame n of office.pcap, numbered from 1 as Wireshark and sniff.py number them."""
    return frames()[n - 1][1]


def ip_bytes(n: int) -> bytes:
    """The IPv4 packet in frame n, from its first byte to the end of the frame (padding included)."""
    data = frame(n)
    return data[18:] if data[12:14] == b'\x81\x00' else data[14:]


def segment(n: int) -> bytes:
    """The TCP or UDP bytes in frame n: after the IPv4 header, up to the IPv4 total length."""
    ip = ip_bytes(n)
    return ip[(ip[0] & 0x0F) * 4:struct.unpack('!H', ip[2:4])[0]]


def refuses(mod, name: str, data: bytes, what: str):
    """mod.name(data) must raise Malformed: not return, and not crash with another error."""
    try:
        result = getattr(mod, name)(data)
    except NotImplementedError:
        raise
    except mod.Malformed:
        return
    except ValueError:
        raise AssertionError(f'{name}() raised ValueError for {what}: raise Malformed instead (it is a kind of '
                             'ValueError), so that decode() can catch it') from None
    except (struct.error, IndexError) as err:
        kind = 'struct.error' if isinstance(err, struct.error) else type(err).__name__
        raise AssertionError(f'{name}() crashed with {kind} for {what}: check the length before you unpack or '
                             'index, and raise Malformed') from None
    raise AssertionError(f'{name}() returned {short(result, 50)} for {what}: it should raise Malformed')


def reads(mod, name: str, data: bytes, what: str):
    """mod.name(data) for good bytes: a Malformed here means the code refused something it should read."""
    try:
        return getattr(mod, name)(data)
    except mod.Malformed as err:
        raise AssertionError(f'{name}() refused {what}: {err}') from None


def fake(packets, n: int, t: float, length: int, kind: str = 'TCP', src: str = '10.0.0.1', dst: str = '10.0.0.2',
         ports: tuple[int, int] = (50000, 443), flags: int = 0x02, vlan: int | None = None,
         captured: int | None = None, checksum_ok: bool = True, mf: bool = False, offset: int = 0,
         error: str = ''):
    """A Packet made by hand, so that Stats.add() can be checked before decode() works."""
    link = kind if kind in ('ARP', 'IPv6') else 'IPv4'
    eth = packets.Ethernet(dst='00:00:5e:00:53:02', src='00:00:5e:00:53:01',
                           ethertype={'IPv4': 0x0800, 'ARP': 0x0806, 'IPv6': 0x86DD}[link], vlan=vlan, payload=b'')
    p = packets.Packet(n, t, length, length if captured is None else captured, eth=eth, link=link, kind=kind,
                       error=error)
    if link == 'IPv4':
        p.ip = packets.IPv4(header_len=20, tos=0, total_len=length - 14, ident=n, dont_fragment=not (mf or offset),
                            more_fragments=mf, frag_offset=offset, ttl=64,
                            protocol={'TCP': 6, 'UDP': 17, 'ICMP': 1}[kind], checksum=0, src=src, dst=dst,
                            options=b'', checksum_ok=checksum_ok, truncated=False, payload=b'')
        if kind == 'TCP' and not offset:
            p.tcp = packets.TCP(ports[0], ports[1], 1000, 0, 20, flags, 1024, b'')
        elif kind == 'UDP' and not offset:
            p.udp = packets.UDP(ports[0], ports[1], 8, b'')
    return p


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


class FakeSocket:
    """A raw socket stand-in: it hands over the items in order, with None (or nothing left) meaning a
    quiet moment, which takes the socket's timeout on the fake clock and raises socket.timeout."""

    def __init__(self, items, clock: FakeClock, gap: float = 0.01):
        self.items, self.clock, self.gap = list(items), clock, gap
        self.timeout, self.sizes, self.calls = None, [], 0

    def settimeout(self, value):
        self.timeout = value

    def recv(self, size, flags=0):
        self.sizes.append(size)
        self.calls += 1
        if self.calls > 3000:
            raise AssertionError('listen() went on calling recv() after the time was up: compare clock() - start '
                                 'with seconds each time round, using the clock passed in')
        item = self.items.pop(0) if self.items else None
        if item is None:
            if not self.timeout:
                raise AssertionError('recv() would wait here for ever, as the network is quiet and the socket has '
                                     'no timeout: call sock.settimeout(0.5) first')
            self.clock.t += self.timeout
            raise socket.timeout('timed out')
        self.clock.t += self.gap
        return item

    def recvfrom(self, size, flags=0):
        return self.recv(size, flags), ('192.0.2.1', 0)


def run_listen(capture, items, gap=0.01, **limits):
    clock = FakeClock()
    sock = FakeSocket(items, clock, gap)
    try:
        got = list(capture.listen(sock, clock=clock, now=lambda: 5000.0 + clock.t, **limits))
    except socket.timeout:
        raise AssertionError('listen() let socket.timeout out: half a second of quiet is normal; catch it '
                             '(except socket.timeout) and listen again') from None
    return got, sock, clock


@check('practice files: data/office.pcap and data/raw-ip.pcap are there and unchanged')
def _():
    for name, digest in SHA.items():
        path = DATA / name
        expect(path.exists(), f'data/{name} is missing: unzip the kit again to get it back')
        expect(hashlib.sha256(path.read_bytes()).hexdigest() == digest,
               f'data/{name} was changed: unzip the kit again for the original, and save your own captures '
               'under other names')
    expect(len(frames()) == 196 and len(frames('raw-ip.pcap')) == 10,
           'the practice captures should hold 196 and 10 packets')


@check('done parts: PcapFile, PcapWriter, mac_text(), flag_names() and hexdump()')
def _():
    capture, packets = load('capture'), load('packets')
    office = capture.PcapFile(DATA / 'office.pcap')
    records = list(office)
    expect(office.linktype == 1 and len(records) == 196 and records[0].time == START,
           f'PcapFile read {len(records)} records with link type {office.linktype}: was capture.py changed?')
    expect(len(records[178].data) == 128 and records[178].length == 1514,
           'PcapFile gave the wrong lengths for frame 179: was capture.py changed?')
    raw = capture.PcapFile(DATA / 'raw-ip.pcap')
    expect(raw.linktype == 101 and len(list(raw)) == 10, 'PcapFile cannot read data/raw-ip.pcap: was capture.py '
                                                         'changed?')
    folder = workdir()
    with capture.PcapWriter(folder / 'copy.pcap', 1) as saved:
        for record in records[:5]:
            saved.write(record.time, record.data, record.length)
    again = [(r.time, r.data, r.length) for r in capture.PcapFile(folder / 'copy.pcap')]
    expect(again == [(r.time, r.data, r.length) for r in records[:5]],
           'a file saved by PcapWriter does not read back the same: was capture.py changed?')
    (folder / 'saved.pcapng').write_bytes(bytes.fromhex('0a0d0d0a') + bytes(28))
    try:
        capture.PcapFile(folder / 'saved.pcapng')
        raise AssertionError('PcapFile should refuse a pcapng file and say how to save it as pcap')
    except capture.NotPcap as err:
        expect('Save As' in str(err), 'PcapFile should say how to save a pcapng file as pcap')
    expect(packets.mac_text(bytes.fromhex('00005e005323')) == '00:00:5e:00:53:23', 'mac_text() was changed')
    expect((packets.flag_names(0x02), packets.flag_names(0x12), packets.flag_names(0x18)) == ('SYN', 'SYN ACK',
                                                                                              'PSH ACK'),
           'flag_names() was changed')
    lines = packets.hexdump(b'GET /menu HTTP/1.1\r\n', 64)
    expect(len(lines) == 2 and '47 45 54 20' in lines[0] and lines[0].endswith('GET /menu HTTP/1'),
           'hexdump() was changed')


@check('parse_ethernet(): the two addresses, the EtherType and the payload')
def _():
    packets = load('packets')
    arp = reads(packets, 'parse_ethernet', frame(1), 'frame 1, an ARP request')
    expect(isinstance(arp.dst, str) and isinstance(arp.src, str),
           f'dst is {short(arp.dst, 40)}: give the addresses as text, with mac_text()')
    expect((arp.dst, arp.src) != ('00:00:5e:00:53:23', 'ff:ff:ff:ff:ff:ff'),
           'dst and src are swapped: the destination comes first in the frame, then the source')
    expect((arp.dst, arp.src) == ('ff:ff:ff:ff:ff:ff', '00:00:5e:00:53:23'),
           f'frame 1 (the laptop asking everyone): dst {arp.dst} and src {arp.src}; expected ff:ff:ff:ff:ff:ff '
           'and 00:00:5e:00:53:23')
    expect(isinstance(arp.ethertype, int), f'ethertype is {short(arp.ethertype, 40)}: unpack it with H, which '
                                           'gives a number')
    expect(arp.ethertype == 0x0806, f'frame 1 has EtherType 0x0806 (ARP), not {arp.ethertype:#06x}')
    expect(arp.vlan is None, f'frame 1 has no VLAN tag, so vlan should be None, not {short(arp.vlan, 30)}')
    expect(arp.payload == frame(1)[14:], f'the payload of frame 1 is its last 46 bytes, after the 14-byte '
                                         f'header; got {len(arp.payload)} bytes')
    dns = reads(packets, 'parse_ethernet', frame(3), 'frame 3, a DNS query')
    expect((dns.dst, dns.src, dns.ethertype) == ('00:00:5e:00:53:01', '00:00:5e:00:53:23', 0x0800),
           f'frame 3 (a DNS query to the router): got dst {dns.dst}, src {dns.src}, EtherType '
           f'{dns.ethertype:#06x}')
    expect(dns.payload == frame(3)[14:], 'the payload of frame 3 should start at byte 14, with its IPv4 header')


@check('parse_ethernet(): reads a VLAN tag, and refuses a frame too short for its header')
def _():
    packets = load('packets')
    sip = reads(packets, 'parse_ethernet', frame(165), 'frame 165, a frame with a VLAN tag')
    expect(sip.ethertype != 0x8100, 'frame 165 carries a VLAN tag: when the EtherType is 0x8100, read the tag and '
                                    'then the real EtherType from the next 4 bytes')
    expect(sip.vlan != 0x6014, 'vlan is 24596 (0x6014): the 2 bytes hold the priority too; keep the low 12 bits '
                               'with & 0x0FFF')
    expect(sip.vlan == 20, f'frame 165 is on VLAN 20, not {short(sip.vlan, 30)}')
    expect(sip.ethertype == 0x0800, f'frame 165 carries IPv4 (0x0800) after its tag, not {sip.ethertype:#06x}')
    expect(sip.payload == frame(165)[18:], f'with a tag, the payload starts at byte 18 (14 for the header, 4 for '
                                           f'the tag); got {len(sip.payload)} bytes')
    expect(reads(packets, 'parse_ethernet', frame(1)[:14], 'a 14-byte frame').payload == b'',
           'a frame of exactly 14 bytes is a header with an empty payload, not malformed')
    refuses(packets, 'parse_ethernet', frame(1)[:13], 'a 13-byte frame')
    refuses(packets, 'parse_ethernet', frame(165)[:16], 'a VLAN-tagged frame cut to 16 bytes')


@check('internet_checksum(): the RFC 1071 sum, carries folded back, odd lengths padded')
def _():
    packets = load('packets')
    got = packets.internet_checksum(bytes.fromhex('0001f203f4f5f6f7'))
    expect(isinstance(got, int), f'it returned {short(got, 40)}: return the checksum as a number')
    expect(got >= 0, f'it returned {got}: ~ gives a negative number in Python; keep 16 bits with ~total & 0xFFFF')
    expect(got != 0xDDF2, "it returned 0xddf2, the sum itself: return the sum's one's complement, ~total & 0xFFFF")
    expect(got != 0x0D22, 'it returned 0x0d22, with its bytes the wrong way round: read the 16-bit words '
                          "big-endian, with '!H'")
    expect(got != 0x220F, 'it returned 0x220f: the words add up to 0x2ddf0, more than 16 bits, so add the carry '
                          'back in, total = (total & 0xFFFF) + (total >> 16), and repeat while total > 0xFFFF')
    expect(got == 0x220D, f'the example in RFC 1071, 00 01 f2 03 f4 f5 f6 f7, sums to 0xddf2, so its checksum is '
                          f'0x220d, not {got:#06x}')
    carry = packets.internet_checksum(bytes.fromhex('ffffffff0001'))
    expect(carry == 0xFFFE, f'ff ff ff ff 00 01 gave {carry:#06x}, not 0xfffe: add the carry above 16 bits back '
                            'in, total = (total & 0xFFFF) + (total >> 16), and repeat while total > 0xFFFF')
    odd = packets.internet_checksum(bytes.fromhex('0001f203f4f5f6'))
    expect(odd == 0x2304, f'7 bytes gave {odd:#06x}, not 0x2304: give an odd length one zero byte at the end')
    header = ip_bytes(3)[:20]
    expect(packets.internet_checksum(header) == 0, 'over the IPv4 header of frame 3, which holds its own correct '
                                                   'checksum, the answer should be 0')
    blank = header[:10] + b'\x00\x00' + header[12:]
    expect(packets.internet_checksum(blank) == 0x0952, 'with its checksum field set to 0, the header of frame 3 '
                                                       'should give the checksum it carries, 0x0952')


@check('parse_ipv4(): every field, addresses as text, and a header with an option')
def _():
    packets = load('packets')
    ip = reads(packets, 'parse_ipv4', ip_bytes(3), 'frame 3, an ordinary DNS query')
    expect(isinstance(ip.src, str), f'src is {short(ip.src, 40)}: give the addresses as text, with ip_text()')
    expect((ip.src, ip.dst) == ('192.168.1.23', '192.168.1.1'),
           f'frame 3 goes from 192.168.1.23 to 192.168.1.1, not from {ip.src} to {ip.dst}')
    expect(ip.header_len != 5, 'header_len is 5: the IHL counts 4-byte words, so header_len = IHL * 4')
    for name in ('dont_fragment', 'more_fragments', 'checksum_ok', 'truncated'):
        value = getattr(ip, name)
        expect(isinstance(value, bool), f'{name} is {short(value, 30)}: give True or False, such as '
                                        f'bool(flags & 0x4000)')
    want = dict(header_len=20, tos=0, total_len=58, ident=0x6DF8, dont_fragment=True, more_fragments=False,
                frag_offset=0, ttl=128, protocol=17, checksum=0x0952, options=b'', checksum_ok=True, truncated=False)
    hints = {'dont_fragment': ": Don't Fragment is 0x4000 in the flags and offset field, More Fragments 0x2000",
             'more_fragments': ": Don't Fragment is 0x4000 in the flags and offset field, More Fragments 0x2000",
             'ttl': ': the TTL is the 9th byte, after ident and the flags and offset field',
             'checksum_ok': ': sum the header with internet_checksum(); a correct header gives 0'}
    for name, value in want.items():
        got = getattr(ip, name)
        expect(got == value, f'frame 3 (a DNS query): {name} is {short(got, 30)}, expected {short(value, 30)}'
               + hints.get(name, ''))
    expect(ip.payload == segment(3), f'the payload of frame 3 should be its 38-byte UDP datagram, after the header; '
                                     f'got {len(ip.payload)} bytes')
    igmp = reads(packets, 'parse_ipv4', ip_bytes(94), 'frame 94, a header with an option')
    expect(igmp.header_len == 24, f'frame 94 has a 24-byte header (IHL 6: 20 bytes and a 4-byte option), not '
                                  f'{igmp.header_len}')
    expect(igmp.options == bytes.fromhex('94040000'),
           f'the options of frame 94 are 94 04 00 00 (Router Alert): the bytes from 20 up to header_len; got '
           f'{short(igmp.options, 30)}')
    expect(igmp.payload == segment(94), 'the payload of frame 94 starts after the option, at header_len: the 8-byte '
                                        'IGMP message')
    expect((igmp.ttl, igmp.protocol, igmp.tos, igmp.dont_fragment, igmp.total_len) == (1, 2, 0xC0, False, 32),
           f'frame 94: ttl {igmp.ttl}, protocol {igmp.protocol}, tos {igmp.tos}, dont_fragment '
           f'{igmp.dont_fragment}, total_len {igmp.total_len}; expected 1, 2, 192, False, 32')


@check('parse_ipv4(): drops the padding, notices a packet cut short, and refuses broken headers')
def _():
    packets = load('packets')
    ack = reads(packets, 'parse_ipv4', ip_bytes(7), 'frame 7, a packet followed by padding')
    expect(len(ack.payload) == 20, f'frame 7 is a 60-byte frame carrying a 40-byte packet, so the payload is its '
                                   f'20-byte TCP header, not {len(ack.payload)} bytes: stop at total_len, '
                                   f'data[header_len:total_len], to drop the padding')
    expect(ack.truncated is False, 'frame 7 is whole: truncated should be False')
    cut = reads(packets, 'parse_ipv4', ip_bytes(179), 'frame 179, a packet the capture cut short')
    expect(cut.total_len == 1500 and cut.truncated is True,
           'the capture kept only 128 bytes of frame 179, so 114 of its 1500-byte packet: truncated should be True '
           '(fewer bytes than total_len)')
    expect(len(cut.payload) == 94, f'frame 179 holds 94 bytes after its header; the payload has {len(cut.payload)}')
    good = ip_bytes(3)
    refuses(packets, 'parse_ipv4', good[:19], 'only 19 bytes')
    refuses(packets, 'parse_ipv4', bytes([0x65]) + good[1:], 'version 6 in the first 4 bits')
    refuses(packets, 'parse_ipv4', bytes([0x44]) + good[1:], 'an IHL of 4 (a 16-byte header)')
    refuses(packets, 'parse_ipv4', bytes([0x4F]) + good[1:40], 'an IHL of 15 (a 60-byte header) in 40 bytes')
    refuses(packets, 'parse_ipv4', good[:2] + struct.pack('!H', 12) + good[4:], 'a total length of 12')


@check('parse_ipv4(): fragment flags and offsets, and a header whose checksum is wrong')
def _():
    packets = load('packets')
    first = reads(packets, 'parse_ipv4', ip_bytes(160), 'frame 160, a first fragment')
    second = reads(packets, 'parse_ipv4', ip_bytes(161), 'frame 161, a last fragment')
    expect(first.more_fragments is True and first.frag_offset == 0,
           f'frame 160 is the first fragment of a DNS answer: more_fragments True and frag_offset 0, not '
           f'{first.more_fragments} and {first.frag_offset}')
    expect(second.frag_offset != 185, 'frag_offset is 185: the field counts 8-byte blocks, so multiply it by 8')
    expect(second.more_fragments is False and second.frag_offset == 1480,
           f'frame 161 is the last fragment: more_fragments False and frag_offset 1480, not '
           f'{second.more_fragments} and {second.frag_offset}')
    expect(first.ident == second.ident == 0x5B21, 'the two fragments share the ident 0x5b21')
    try:
        bad = packets.parse_ipv4(ip_bytes(192))
    except packets.Malformed:
        raise AssertionError('frame 192 raised Malformed: a wrong checksum still leaves a readable header; set '
                             'checksum_ok to False and go on') from None
    expect(bad.checksum_ok is False, 'one bit of frame 192 changed on the way (its TTL now reads 34), so its '
                                     'checksum_ok should be False')
    expect((bad.ttl, bad.src, bad.dst) == (34, '192.168.1.52', '239.255.255.250'),
           'the other fields of frame 192 should still be read')
    wrong = [n for n, (_, data, _) in enumerate(frames(), 1)
             if data[12:14] == b'\x08\x00' and not packets.parse_ipv4(data[14:]).checksum_ok]
    expect(wrong == [192], f'checksum_ok is False for frames {wrong[:6]}, but only frame 192 is damaged: sum the '
                           'whole header, options too, data[:header_len]')


@check('parse_tcp(): ports, sequence numbers, flags, header length and payload')
def _():
    packets = load('packets')
    syn = reads(packets, 'parse_tcp', segment(5), 'frame 5, an ordinary SYN')
    expect((syn.src_port, syn.dst_port) == (50112, 443),
           f'frame 5 goes from port 50112 to 443, not {syn.src_port} to {syn.dst_port}')
    expect(syn.header_len != 8, 'header_len is 8: the data offset is the high 4 bits of its byte, counting 4-byte '
                                'words: (byte >> 4) * 4')
    expect(syn.header_len == 32, f'frame 5 is a SYN with 12 bytes of options, so header_len is 32, not '
                                 f'{syn.header_len}')
    expect(syn.payload == b'', f'a SYN carries no data, but the payload has {len(syn.payload)} bytes: it starts '
                               f'after the options, at header_len')
    expect((syn.flags, syn.seq, syn.ack, syn.window) == (0x02, 1201313306, 0, 64240),
           f'frame 5: flags {syn.flags:#04x}, seq {syn.seq}, ack {syn.ack}, window {syn.window}; expected 0x02, '
           '1201313306, 0, 64240')
    hello = reads(packets, 'parse_tcp', segment(8), 'frame 8, a TLS ClientHello')
    expect((hello.flags, hello.seq, hello.ack, hello.window) == (0x18, 1201313307, 1908340655, 501),
           f'frame 8: flags {hello.flags:#04x}, seq {hello.seq}, ack {hello.ack}, window {hello.window}; expected '
           '0x18 (PSH ACK), 1201313307, 1908340655, 501')
    expect(hello.payload == segment(8)[20:] and len(hello.payload) == 174,
           f'frame 8 carries 174 bytes of TLS after a 20-byte header; the payload has {len(hello.payload)}')
    scan = reads(packets, 'parse_tcp', segment(97), 'frame 97, a probe')
    expect((scan.dst_port, scan.header_len, scan.window) == (21, 24, 1024),
           'frame 97 (a probe of port 21): expected dst_port 21, header_len 24 and window 1024')
    good = segment(5)
    refuses(packets, 'parse_tcp', good[:19], 'only 19 bytes')
    refuses(packets, 'parse_tcp', good[:12] + bytes([0x40]) + good[13:], 'a data offset of 4 (16 bytes)')
    refuses(packets, 'parse_tcp', good[:12] + bytes([0xF0]) + good[13:], 'a data offset of 15 (60 bytes) in 32 '
                                                                         'bytes')


@check('parse_udp(): ports, length and payload')
def _():
    packets = load('packets')
    query = reads(packets, 'parse_udp', segment(3), 'frame 3, a DNS query')
    expect((query.src_port, query.dst_port, query.length) == (52144, 53, 38),
           f'frame 3: ports {query.src_port} to {query.dst_port}, length {query.length}; expected 52144 to 53, 38')
    expect(query.payload == segment(3)[8:], f'the payload of frame 3 is the 30-byte DNS query after the 8-byte '
                                            f'header; got {len(query.payload)} bytes')
    sip = reads(packets, 'parse_udp', segment(165), 'frame 165, a SIP request')
    expect(sip.payload.startswith(b'OPTIONS sip:'), 'the payload of frame 165 should start with the SIP request')
    extra = reads(packets, 'parse_udp', segment(3) + bytes(6), 'a DNS query with 6 bytes after it')
    expect(extra.payload == segment(3)[8:], 'the payload ends at length: 6 bytes after the datagram should be left '
                                            'out, data[8:length]')
    refuses(packets, 'parse_udp', segment(3)[:7], 'only 7 bytes')
    refuses(packets, 'parse_udp', segment(3)[:4] + struct.pack('!H', 4) + segment(3)[6:], 'a length of 4')


@check('decode(): reads every practice frame, layer by layer, from Ethernet and from raw IP')
def _():
    packets = load('packets')
    decoded = [packets.decode(data, packets.LINK_ETHERNET, n, t, length)
               for n, (t, data, length) in enumerate(frames(), 1)]
    errors = [f'frame {p.number}: {p.error}' for p in decoded if p.error]
    expect(not errors, 'decode() could not read ' + '; '.join(errors[:3]))
    kinds = Counter(p.kind for p in decoded)
    want = {'TCP': 142, 'UDP': 25, 'ARP': 14, 'ICMP': 8, 'IPv6': 4, 'LLDP': 2, 'IGMP': 1}
    expect(kinds == want, f'the 196 frames decode as {dict(kinds.most_common())}; expected {want}')
    expect('TLS ClientHello for shop.example' in decoded[7].info,
           f'frame 8 should show the server name it asks for, not {short(decoded[7].info, 50)}')
    expect(decoded[3].names == {'203.0.113.10': 'shop.example'}, 'frame 4 is the DNS answer for shop.example')
    expect(decoded[164].eth.vlan == 20 and decoded[164].info.startswith('OPTIONS sip:'),
           'frame 165 should decode as SIP on VLAN 20')
    expect(decoded[160].udp is None and 'fragment' in decoded[160].notes,
           'frame 161 is a later fragment: it has no UDP header of its own')
    expect(decoded[178].notes == ['cut short: 128 of 1514 bytes kept'] and decoded[191].notes ==
           ['IPv4 checksum wrong'], 'frames 179 and 192 should be marked cut short and IPv4 checksum wrong')
    raw = [packets.decode(data, packets.LINK_RAW, n, t, length)
           for n, (t, data, length) in enumerate(frames('raw-ip.pcap'), 1)]
    expect(all(p.eth is None and p.ip and not p.error for p in raw),
           'the packets in data/raw-ip.pcap start at the IPv4 header and should all decode')
    expect(raw[0].info == 'DNS query A news.example' and raw[5].info.endswith('GET /today HTTP/1.1'),
           f'raw-ip.pcap: packet 1 shows {short(raw[0].info, 40)} and packet 6 {short(raw[5].info, 40)}')
    expect(packets.decode(b'\x00' * 10).error, 'decode() of 10 zero bytes should report an error')


@check('Stats.add(): counts packets, bytes, the first and last time, and what each frame carries')
def _():
    packets, stats = load('packets'), load('stats')
    s = stats.Stats()
    for p in [fake(packets, 1, 100.0, 60, kind='ARP'), fake(packets, 2, 99.5, 66),
              fake(packets, 3, 101.25, 300, kind='UDP', src='10.0.0.3', dst='10.0.0.4', ports=(5060, 5060),
                   vlan=20)]:
        s.add(p)
    expect((s.packets, s.bytes) == (3, 426), f'3 packets of 60, 66 and 300 bytes: got packets {s.packets} and '
                                             f'bytes {s.bytes}')
    expect(s.first == 99.5, f'first is {s.first}, not 99.5: keep the earliest time seen, min(), as packets can '
                            'arrive out of order')
    expect(s.last == 101.25, f'last is {s.last}, not 101.25: keep the latest time seen')
    expect(dict(s.links) == {'ARP': 1, 'IPv4': 2}, f'links is {dict(s.links)}: count p.link for every packet')
    expect(dict(s.vlans) == {20: 1}, f'vlans is {dict(s.vlans)}: count p.eth.vlan only when it is not None')
    expect(dict(s.protocols) == {'TCP': 1, 'UDP': 1}, f'protocols is {dict(s.protocols)}: count p.kind only for '
                                                      'packets with an IPv4 header')
    expect(dict(s.talkers) == {'10.0.0.1': 66, '10.0.0.3': 300},
           f'talkers is {dict(s.talkers)}: add p.length to the IPv4 source address of each packet')


@check('Stats.add(): service ports, TCP flags, the SYNs that show a scan, and the unusual')
def _():
    packets, stats = load('packets'), load('stats')
    s = stats.Stats()
    back = dict(src='10.0.0.2', dst='10.0.0.1', ports=(443, 50000))
    for p in [fake(packets, 1, 1.0, 66, flags=0x02), fake(packets, 2, 1.1, 66, flags=0x12, **back),
              fake(packets, 3, 1.2, 60, flags=0x10), fake(packets, 4, 1.3, 60, flags=0x11),
              fake(packets, 5, 1.4, 60, flags=0x14, **back),
              fake(packets, 6, 1.5, 72, kind='UDP', ports=(52144, 53))]:
        s.add(p)
    expect(s.ports[('TCP', 50000)] == 0, 'ports counts 50000: use the lower of the two ports, min(src_port, '
                                         'dst_port), so the answers from 443 count as 443 too')
    expect(dict(s.ports) == {('TCP', 443): 5, ('UDP', 53): 1},
           f"ports is {dict(s.ports)}; expected {{('TCP', 443): 5, ('UDP', 53): 1}}")
    expect(s.flags['SYN'] == 1, f"SYN is {s.flags['SYN']}, not 1: a SYN with ACK is the answer, counted as "
                                'SYN-ACK only')
    expect(s.flags['RST'] == 1 and s.flags['FIN'] == 1, 'count RST and FIN whenever the flag is set, such as '
                                                        'flags & RST, even with ACK beside it')
    expect(dict(s.flags) == {'SYN': 1, 'SYN-ACK': 1, 'RST': 1, 'FIN': 1},
           f'flags is {dict(s.flags)}; expected one each of SYN, SYN-ACK, RST and FIN')
    expect(dict(s.syn_ports) == {('10.0.0.1', '10.0.0.2'): {443}},
           f'syn_ports is {dict(s.syn_ports)}: only a SYN without ACK adds its destination port, under '
           '(source, destination)')
    probe = stats.Stats()
    for port in range(20, 32):
        probe.add(fake(packets, port, 2.0, 60, src='10.0.0.66', dst='10.0.0.10', ports=(41873, port)))
    expect(probe.scans() == [('10.0.0.66', '10.0.0.10', list(range(20, 32)))],
           f'12 SYNs to 12 ports of one address should show as a scan; scans() gave {short(probe.scans(), 60)}')
    odd = stats.Stats()
    for p in [fake(packets, 1, 3.0, 1514, captured=128), fake(packets, 2, 3.1, 60, checksum_ok=False),
              fake(packets, 3, 3.2, 1514, kind='UDP', mf=True), fake(packets, 4, 3.3, 242, kind='UDP', offset=1480),
              fake(packets, 5, 3.4, 60, kind='ARP', error='an Ethernet header needs 14 bytes')]:
        odd.add(p)
    want = {'cut short': 1, 'IPv4 checksum wrong': 1, 'fragment': 2, 'malformed': 1}
    expect(dict(odd.unusual) == want, f'unusual is {dict(odd.unusual)}; expected {want}. A fragment has More '
                                      'Fragments set or an offset that is not 0')


@check('the practice capture: 196 packets, the top talker, the busiest ports and the port scan')
def _():
    packets, stats = load('packets'), load('stats')
    s = stats.Stats()
    for n, (t, data, length) in enumerate(frames(), 1):
        s.add(packets.decode(data, packets.LINK_ETHERNET, n, t, length))
    expect((s.packets, s.bytes) == (196, 72_797), f'{s.packets} packets and {s.bytes} bytes; expected 196 and '
                                                  '72797')
    expect(s.first == START and round(s.last - s.first, 4) == 58.8011, 'the capture runs 58.8011 seconds from '
                                                                        '04:45:00 UTC')
    expect(dict(s.links) == {'IPv4': 176, 'ARP': 14, 'IPv6': 4, 'LLDP': 2} and dict(s.vlans) == {20: 4},
           f'links {dict(s.links)}, vlans {dict(s.vlans)}')
    expect(dict(s.protocols) == {'TCP': 142, 'UDP': 25, 'ICMP': 8, 'IGMP': 1}, f'protocols {dict(s.protocols)}')
    top = s.ports.most_common(3)
    expect(top == [(('TCP', 443), 79), (('TCP', 80), 15), (('UDP', 53), 8)], f'the top ports are {top}')
    expect(dict(s.flags) == {'SYN': 28, 'SYN-ACK': 6, 'RST': 25, 'FIN': 6}, f'flags {dict(s.flags)}')
    expect(s.talkers.most_common(1) == [('203.0.113.10', 56_119)],
           f'the top talker is {s.talkers.most_common(1)}; expected shop.example, 203.0.113.10, with 56119 bytes')
    expect(dict(s.unusual) == {'fragment': 2, 'cut short': 1, 'IPv4 checksum wrong': 1},
           f'unusual {dict(s.unusual)}')
    scans = s.scans()
    expect(len(scans) == 1 and scans[0][:2] == ('192.168.1.66', '192.168.1.10') and len(scans[0][2]) == 25,
           f'one scan should show: 192.168.1.66 trying 25 ports of 192.168.1.10; got {short(scans, 60)}')


@check('listen(): listens through quiet moments, and stops at the count or the time')
def _():
    capture = load('capture')
    got, sock, clock = run_listen(capture, [b'one', None, b'two', b'three'], count=2)
    expect(sock.timeout and sock.timeout <= 1, f'sock.settimeout() was given {short(sock.timeout, 20)}: use a '
                                               'short timeout such as 0.5, so the time limit and Ctrl+C are '
                                               'checked often')
    expect([data for _, data in got] == [b'one', b'two'],
           f'with count=2 it gave {short([d for _, d in got], 50)}: yield each packet, go on after a quiet '
           'moment, and stop once count packets have come')
    expect(all(isinstance(when, float) and 6000 <= when <= 6001 for when, _ in got),
           'yield (now(), data): the time from the now passed in, then the bytes')
    expect(min(sock.sizes) >= 65_535, f'recv() was asked for {min(sock.sizes)} bytes: one packet can be 65,535 '
                                      'bytes long; use BUFFER_SIZE')
    got, sock, clock = run_listen(capture, [], seconds=3)
    expect(clock.t - 1000 >= 3, f'with seconds=3 on a quiet network it stopped after {clock.t - 1000:.1f} '
                                'seconds: take the start time and the time now both from clock(), the function '
                                'passed in')
    expect(got == [] and clock.t - 1000 <= 3.6, f'with seconds=3 on a quiet network it went on for '
                                                f'{clock.t - 1000:.1f} seconds: check clock() - start >= seconds '
                                                'each time round')
    got, sock, clock = run_listen(capture, [b'x'] * 1000, seconds=1)
    expect(95 <= len(got) <= 105, f'a packet every 0.01 s for seconds=1 should give about 100 packets, not '
                                  f'{len(got)}')
    got, sock, clock = run_listen(capture, [b'a', b'b', b'c'], count=0)
    expect(got == [], 'count=0 should give no packets')


@check('sniff.py: a log of all 196 practice packets with payload bytes, and the summary')
def _():
    sniff = load('sniff')
    folder = workdir()
    log = folder / 'office-log.txt'
    code = sniff.main([str(folder / 'data' / 'office.pcap'), '--payload', '16', '--log', str(log)])
    expect(code == 0 and log.exists(), f'python sniff.py data/office.pcap --payload 16 --log office-log.txt '
                                       f'returned {code}')
    text = log.read_text(encoding='utf-8')
    numbered = [line for line in text.splitlines() if re.match(r'\s*\d+\s+\d+\.\d{3}\s+\d+\s', line)]
    expect(len(numbered) == 196, f'the log has {len(numbered)} packet lines, not 196')
    expect('0000  47 45 54 20 2f 6d 65 6e 75 20 48 54 54 50 2f 31  GET /menu HTTP/1' in text,
           'the log should show the first 16 bytes of the GET request in frame 75')
    for line in ('Packets    196, 71.1 KB on the wire, over 58.8 seconds', 'Unusual    fragment 2, cut short 1, '
                 'IPv4 checksum wrong 1', 'Port scan? 192.168.1.66 sent SYNs to 25 ports of 192.168.1.10'):
        expect(line in text, f'the summary in the log should say: {line}')
    code = sniff.main([str(folder / 'data' / 'raw-ip.pcap'), '--summary', '--log', str(folder / 'raw-log.txt')])
    raw = (folder / 'raw-log.txt').read_text(encoding='utf-8')
    expect(code == 0 and 'Packets    10, 656 bytes' in raw and 'news.example' in raw,
           'python sniff.py data/raw-ip.pcap --summary should sum up its 10 packets')

# ---------------------------------------------------------------- run them
if __name__ == '__main__':
    say('Checking your code\n')
    for name, fn in CHECKS:
        err = run_one(fn)
        results.append(err is None)
        say(f'  {"PASS" if err is None else "FAIL"}  {name}')
        if err is not None:
            say(f'        {explain(err)}')
    passed = sum(results)
    say(f'\n{passed} of {len(results)} checks passed.')
    if passed == len(results):
        say('Your code does everything the checker tests. Now work through the test plan in the guide.')
    OUT.flush()
    os._exit(0 if passed == len(results) else 1)

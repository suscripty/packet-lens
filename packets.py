"""packets.py: turn the raw bytes of one captured frame into named fields.

A frame is headers inside headers: an Ethernet header, then an IPv4 header, then a TCP or UDP header, then
the bytes the program sent. Each header is a fixed layout of bytes in network byte order (big-endian), so
struct.unpack() reads one in a single call:

    '!'  network byte order    B  1 byte    H  2 bytes    L  4 bytes    4s  4 raw bytes    6s  6 raw bytes

Done for you: Malformed, the dataclasses, mac_text(), flag_names(), hexdump(), decode() and the short
descriptions of what a packet carries. Yours: TODO 1 to TODO 4. Run "python check.py" after each one.
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

LINK_ETHERNET, LINK_RAW = 1, 101        # pcap link types: Ethernet frames, or bare IP packets (Windows live)
ETHER_NAMES = {0x0800: 'IPv4', 0x0806: 'ARP', 0x86DD: 'IPv6', 0x88CC: 'LLDP'}
PROTO_NAMES = {1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6'}
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


class Malformed(ValueError):
    """The bytes are too short for the header, or a field holds a value the layout does not allow."""


@dataclass
class Ethernet:
    dst: str                # the receiver's MAC address, such as 'ff:ff:ff:ff:ff:ff' (everyone)
    src: str                # the sender's MAC address
    ethertype: int          # what the payload is: 0x0800 IPv4, 0x0806 ARP, 0x86DD IPv6
    vlan: int | None        # the VLAN id from an 802.1Q tag, or None when the frame has no tag
    payload: bytes          # everything after the header (and after the tag)


@dataclass
class IPv4:
    header_len: int         # in bytes: the IHL field times 4, from 20 to 60
    tos: int                # type of service (DSCP and ECN)
    total_len: int          # the whole packet in bytes, header included
    ident: int              # the same in every fragment of one packet
    dont_fragment: bool
    more_fragments: bool
    frag_offset: int        # in bytes: where this fragment's data goes (the field counts 8-byte blocks)
    ttl: int
    protocol: int           # 1 ICMP, 2 IGMP, 6 TCP, 17 UDP
    checksum: int
    src: str                # such as '192.168.1.23'
    dst: str
    options: bytes          # b'' unless the header is longer than 20 bytes
    checksum_ok: bool       # internet_checksum() over the header gives 0
    truncated: bool         # the capture kept fewer bytes than total_len
    payload: bytes          # the bytes after the header, up to total_len: Ethernet padding dropped


@dataclass
class TCP:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    header_len: int         # in bytes: the data offset field times 4, from 20 to 60
    flags: int              # FIN 0x01, SYN 0x02, RST 0x04, PSH 0x08, ACK 0x10, URG 0x20
    window: int
    payload: bytes


@dataclass
class UDP:
    src_port: int
    dst_port: int
    length: int             # header and data, in bytes
    payload: bytes


@dataclass
class Packet:
    """One frame, decoded as far as Packet Lens goes: made by decode()."""
    number: int             # 1 for the first frame
    time: float             # seconds since 1 January 1970 (UTC)
    length: int             # bytes on the wire
    captured: int           # bytes the capture kept: fewer than length when it was cut short
    eth: Ethernet | None = None
    ip: IPv4 | None = None
    tcp: TCP | None = None
    udp: UDP | None = None
    link: str = ''          # what the frame carries: 'IPv4', 'ARP', 'IPv6', 'LLDP' or 'EtherType 0x88b5'
    kind: str = ''          # the protocol inside IPv4 ('TCP', 'UDP', 'ICMP', 'IGMP'), or the same as link
    info: str = ''          # a short description, such as 'DNS query A shop.example'
    error: str = ''         # why a header could not be read, or ''
    names: dict = field(default_factory=dict)       # address -> name, from a DNS answer in this packet

    @property
    def payload(self) -> bytes:
        """The innermost bytes Packet Lens reached: the TCP or UDP data, else the IPv4 data."""
        if self.tcp or self.udp:
            return (self.tcp or self.udp).payload
        if self.ip:
            return self.ip.payload
        return self.eth.payload if self.eth else b''

    @property
    def notes(self) -> list[str]:
        """What is unusual about this frame, for its line in the log."""
        out = []
        if self.captured < self.length:
            out.append(f'cut short: {self.captured} of {self.length} bytes kept')
        if self.ip and not self.ip.checksum_ok:
            out.append('IPv4 checksum wrong')
        if self.ip and (self.ip.more_fragments or self.ip.frag_offset):
            out.append('fragment')
        if self.error:
            out.append(f'malformed: {self.error}')
        return out


def mac_text(raw: bytes) -> str:
    """Six bytes as a MAC address: bytes.fromhex('00005e005323') gives '00:00:5e:00:53:23'."""
    return ':'.join(f'{b:02x}' for b in raw)


def ip_text(raw: bytes) -> str:
    """Four bytes as an IPv4 address: bytes([192, 168, 1, 23]) gives '192.168.1.23'."""
    return str(ipaddress.IPv4Address(raw))


def flag_names(flags: int) -> str:
    """TCP flags as words, the telling one first: 0x02 'SYN', 0x12 'SYN ACK', 0x18 'PSH ACK', 0x04 'RST'."""
    names = [name for bit, name in ((SYN, 'SYN'), (FIN, 'FIN'), (RST, 'RST'), (PSH, 'PSH'), (ACK, 'ACK'),
                                    (URG, 'URG')) if flags & bit]
    return ' '.join(names) or 'no flags'


def hexdump(data: bytes, limit: int, indent: str = '      ') -> list[str]:
    """The first limit bytes as lines of 16: offset, the bytes in hex, then the bytes as text ('.' for a byte
    that is not a printable character)."""
    lines = []
    for start in range(0, min(len(data), limit), 16):
        chunk = data[start:min(start + 16, limit)]
        text = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f'{indent}{start:04x}  {chunk.hex(" "):<47}  {text}')
    return lines


# ------------------------------------------------------------------------------ TODO 1: read the Ethernet header
def parse_ethernet(frame: bytes) -> Ethernet:
    """The 14-byte Ethernet header: destination MAC (6 bytes), source MAC (6), EtherType (2), unpacked with
    '!6s6sH'. If the EtherType is 0x8100, a 4-byte 802.1Q VLAN tag comes next: 2 bytes of priority and VLAN
    id (the id is the low 12 bits: & 0x0FFF), then the real EtherType; the payload starts after the tag.
    Use mac_text() for the addresses. Raise Malformed when the frame is shorter than its header (14 bytes,
    or 18 with a tag)."""
    if len(frame) < 14:
        raise Malformed("Ethernet header is too short")

    dst, src, ethertype = struct.unpack("!6s6sH", frame[:14])

    offset = 14
    vlan = None

    if ethertype == 0x8100:
        if len(frame) < 18:
            raise Malformed("VLAN header is too short")

        tci, ethertype = struct.unpack("!HH", frame[14:18])

        vlan = tci & 0x0FFF
        offset = 18

    return Ethernet(
        dst=mac_text(dst),
        src=mac_text(src),
        ethertype=ethertype,
        vlan=vlan,
        payload=frame[offset:]
    )


# ------------------------------------------------------------------------------ TODO 2: the Internet checksum
def internet_checksum(data: bytes) -> int:
    """The checksum of RFC 1071 that IPv4, ICMP, IGMP, UDP and TCP use: add the data up as 16-bit big-endian
    numbers (an odd length gets one zero byte on the end), fold every carry above 16 bits back into the low
    16 bits until none is left, and return the one's complement: ~total & 0xFFFF. Over a header that holds
    its own correct checksum, the answer is 0."""
    if len(data) % 2 == 1:
        data += b'\x00'

    total = 0

    for i in range(0, len(data), 2):
        word = (data[i] << 8) + data[i + 1]
        total += word

    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)

    return (~total) & 0xFFFF

# ------------------------------------------------------------------------------ TODO 3: read the IPv4 header
def parse_ipv4(data: bytes) -> IPv4:
    """The IPv4 header (RFC 791). Unpack its first 20 bytes with '!BBHHHBBH4s4s':
    - The first byte holds two fields: the version in the high 4 bits (>> 4; it must be 4), and the IHL in
      the low 4 bits (& 0x0F), the header's length in 4-byte words: header_len = IHL * 4, at least 20.
      Options fill the header after byte 20.
    - The 2 bytes after ident hold the flags and the fragment offset: 0x4000 is Don't Fragment, 0x2000 is
      More Fragments, and the low 13 bits (& 0x1FFF) count 8-byte blocks: frag_offset = blocks * 8.
    - checksum_ok: internet_checksum() over the whole header, options included, gives 0.
    - payload: the bytes after the header up to total_len, so the zero padding of a short Ethernet frame is
      dropped. truncated: there are fewer bytes than total_len (the capture cut the packet short).
    Use ip_text() for the addresses. Raise Malformed when there are fewer than 20 bytes, the version is not
    4, header_len is below 20 or longer than the data, or total_len is less than header_len."""
    if len(data) < 20:
        raise Malformed("IPv4 header is too short")

    first, tos, total_len, ident, flags_offset, ttl, protocol, checksum, src, dst = (
        struct.unpack("!BBHHHBBH4s4s", data[:20])
    )

    version = first >> 4
    ihl = first & 0x0F
    header_len = ihl * 4

    if version != 4:
        raise Malformed("Not an IPv4 packet")

    if header_len < 20:
        raise Malformed("IPv4 header length is too small")

    if header_len > len(data):
        raise Malformed("IPv4 header is incomplete")

    if total_len < header_len:
        raise Malformed("IPv4 total length is smaller than header")

    options = data[20:header_len]
    header = data[:header_len]

    dont_fragment = bool(flags_offset & 0x4000)
    more_fragments = bool(flags_offset & 0x2000)
    frag_offset = (flags_offset & 0x1FFF) * 8

    truncated = len(data) < total_len
    payload = data[header_len:min(len(data), total_len)]

    return IPv4(
        header_len=header_len,
        tos=tos,
        total_len=total_len,
        ident=ident,
        dont_fragment=dont_fragment,
        more_fragments=more_fragments,
        frag_offset=frag_offset,
        ttl=ttl,
        protocol=protocol,
        checksum=checksum,
        src=ip_text(src),
        dst=ip_text(dst),
        options=options,
        checksum_ok=(internet_checksum(header) == 0),
        truncated=truncated,
        payload=payload,
    )

# ------------------------------------------------------------------------------ TODO 4: read the TCP and UDP headers
def parse_tcp(data: bytes) -> TCP:
    """The TCP header (RFC 9293). Unpack its first 20 bytes with '!HHLLBBHHH': source port, destination
    port, sequence number, acknowledgment number, the data offset (the high 4 bits of its byte: the header's
    length in 4-byte words, so header_len = (byte >> 4) * 4), the flags, the window, the checksum and the
    urgent pointer. Options fill the header after byte 20; the payload is everything after the header.
    Raise Malformed when there are fewer than 20 bytes, or header_len is below 20 or longer than the data."""
    if len(data) < 20:
        raise Malformed("TCP header is too short")

    src, dst, seq, ack, offset_byte, flags, window, checksum, urgent = (
        struct.unpack("!HHLLBBHHH", data[:20])
    )

    header_len = (offset_byte >> 4) * 4

    if header_len < 20:
        raise Malformed("TCP header length is too small")

    if header_len > len(data):
        raise Malformed("TCP header is incomplete")

    return TCP(
        src_port=src,
        dst_port=dst,
        seq=seq,
        ack=ack,
        header_len=header_len,
        flags=flags,
        window=window,
        payload=data[header_len:]
    )

def parse_udp(data: bytes) -> UDP:
    """The UDP header (RFC 768): 8 bytes, '!HHHH': source port, destination port, length (the header and
    the data together) and checksum. The payload is the bytes after the header, up to length. Raise
    Malformed when there are fewer than 8 bytes, or length is below 8."""
    if len(data) < 8:
        raise Malformed("UDP header is too short")

    src, dst, length, checksum = struct.unpack("!HHHH", data[:8])

    if length < 8:
        raise Malformed("UDP length is too small")

    return UDP(
        src_port=src,
        dst_port=dst,
        length=length,
        payload=data[8:min(length, len(data))]
    )

# ------------------------------------------------------------------------------ done: from bytes to a Packet
def decode(frame: bytes, linktype: int = LINK_ETHERNET, number: int = 1, time: float = 0.0,
           length: int | None = None) -> Packet:
    """Read one captured frame as far as Packet Lens goes. Bad bytes never raise: decoding stops at the
    header that cannot be read, and packet.error says why. linktype LINK_RAW means the bytes start with the
    IP header (a raw socket on Windows gives these)."""
    p = Packet(number, time, len(frame) if length is None else length, len(frame))
    try:
        if linktype == LINK_ETHERNET:
            p.eth = parse_ethernet(frame)
            ethertype, data = p.eth.ethertype, p.eth.payload
        elif linktype == LINK_RAW:
            version = frame[0] >> 4 if frame else 0
            if version not in (4, 6):
                raise Malformed(f'a raw packet should start with IP version 4 or 6, not {version}')
            ethertype, data = 0x0800 if version == 4 else 0x86DD, frame
        else:
            raise Malformed(f'link type {linktype} is not one Packet Lens reads')
        p.link = p.kind = ETHER_NAMES.get(ethertype, f'EtherType 0x{ethertype:04x}')
        if ethertype == 0x0800:
            _decode_ipv4(p, data)
        elif ethertype == 0x0806:
            p.info = describe_arp(data)
        elif ethertype == 0x86DD:
            p.info = describe_ipv6(data)
        elif ethertype == 0x88CC:
            p.info = 'a switch saying who it is (LLDP)'
    except Malformed as err:
        p.error = str(err)
        p.link = p.link or 'unreadable'                 # not even the first header could be read
        p.kind = p.kind or p.link
    return p


def _decode_ipv4(p: Packet, data: bytes) -> None:
    p.ip = ip = parse_ipv4(data)
    p.kind = PROTO_NAMES.get(ip.protocol, f'IPv4 protocol {ip.protocol}')
    if ip.frag_offset:                                  # a later fragment: no header of its own to read
        p.info = f'more of packet {ip.ident:#06x}: bytes {ip.frag_offset} to {ip.frag_offset + len(ip.payload) - 1}'
    elif ip.protocol == 6:
        p.tcp = parse_tcp(ip.payload)
        p.info = describe_tcp(p.tcp, ip.total_len - ip.header_len - p.tcp.header_len)
    elif ip.protocol == 17:
        p.udp = parse_udp(ip.payload)
        p.info, p.names = describe_udp(p.udp)
        if ip.more_fragments:
            p.info += f' (part 1 of {p.udp.length} bytes)'
    elif ip.protocol == 1:
        p.info = describe_icmp(ip.payload)
    elif ip.protocol == 2:
        p.info = describe_igmp(ip.payload)


# ------------------------------------------------------------------------------ done: what a packet carries
def describe_arp(data: bytes) -> str:
    if len(data) < 28:
        return 'ARP, cut short'
    op = struct.unpack('!H', data[6:8])[0]
    sender, target = ip_text(data[14:18]), ip_text(data[24:28])
    if op == 1:
        return f'who has {target}? tell {sender}'
    if op == 2:
        return f'{sender} is at {mac_text(data[8:14])}'
    return f'ARP operation {op}'


def describe_ipv6(data: bytes) -> str:
    if len(data) < 40:
        return 'IPv6, cut short'
    return f'IPv6 {PROTO_NAMES.get(data[6], f"next header {data[6]}")}, from {ipaddress.IPv6Address(data[8:24])}'


def describe_icmp(data: bytes) -> str:
    if len(data) < 8:
        return 'ICMP, cut short'
    kind, code = data[0], data[1]
    if kind in (0, 8):
        ident, seq = struct.unpack('!HH', data[4:8])
        return f'echo {"request" if kind == 8 else "reply"} (ping), id {ident} seq {seq}'
    names = {3: 'destination unreachable', 5: 'redirect', 11: 'time exceeded'}
    return f'ICMP type {kind} code {code}' + (f' ({names[kind]})' if kind in names else '')


def describe_igmp(data: bytes) -> str:
    if len(data) < 8:
        return 'IGMP, cut short'
    group = ip_text(data[4:8])
    if data[0] == 0x16:
        return f'joins group {group} (IGMPv2 report)'
    if data[0] == 0x17:
        return f'leaves group {group}'
    if data[0] == 0x11:
        return 'which groups are wanted here? (IGMP query)'
    return f'IGMP type {data[0]:#04x}'


def first_line(payload: bytes) -> str:
    """The first line of a text protocol, such as 'GET /menu HTTP/1.1', cut to 60 characters."""
    line = payload.split(b'\r\n', 1)[0].decode('latin-1')
    return line if len(line) <= 60 else line[:57] + '...'


TEXT_STARTS = (b'GET ', b'POST ', b'PUT ', b'HEAD ', b'DELETE ', b'OPTIONS ', b'HTTP/1.', b'M-SEARCH ',
               b'NOTIFY ', b'SIP/2.0 ', b'REGISTER ', b'INVITE ')


def tls_server_name(payload: bytes) -> str | None:
    """The server name (SNI) in a TLS ClientHello, which travels unencrypted, or None."""
    try:
        if payload[0] != 0x16 or payload[5] != 0x01:      # a handshake record holding a ClientHello
            return None
        pos = 9 + 2 + 32                                  # record and handshake headers, version, random
        pos += 1 + payload[pos]                           # session id
        pos += 2 + struct.unpack('!H', payload[pos:pos + 2])[0]     # cipher suites
        pos += 1 + payload[pos]                           # compression methods
        end = pos + 2 + struct.unpack('!H', payload[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= end:
            kind, size = struct.unpack('!HH', payload[pos:pos + 4])
            if kind == 0:                                 # server_name: list length, type, name length, name
                name_len = struct.unpack('!H', payload[pos + 7:pos + 9])[0]
                return payload[pos + 9:pos + 9 + name_len].decode('ascii')
            pos += 4 + size
    except (IndexError, struct.error, UnicodeDecodeError):
        return None
    return None


def describe_tcp(t: TCP, size: int) -> str:
    """Flags, how many bytes of data the segment carries, and what they look like."""
    text = flag_names(t.flags)
    if size <= 0:
        return text
    text += f', {size} bytes'
    data = t.payload
    if 443 in (t.src_port, t.dst_port) or (len(data) > 2 and data[0] in (0x14, 0x15, 0x16, 0x17)
                                           and data[1] == 3):
        name = tls_server_name(data)
        if name:
            return text + f': TLS ClientHello for {name}'
        if data[:1] == b'\x16' and data[5:6] == b'\x02':
            return text + ': TLS ServerHello'
        return text + ': TLS (encrypted)'
    if data.startswith(TEXT_STARTS):
        return text + f': {first_line(data)}'
    return text


def read_dns_name(data: bytes, pos: int) -> tuple[str, int]:
    """A name in a DNS message, following compression pointers. Returns (name, position after the name)."""
    labels, end, jumps = [], None, 0
    while True:
        size = data[pos]
        if size & 0xC0 == 0xC0:                           # a pointer to a name earlier in the message
            if end is None:
                end = pos + 2
            pos, jumps = ((size & 0x3F) << 8) | data[pos + 1], jumps + 1
            if jumps > 20:
                raise ValueError('a loop of DNS name pointers')
            continue
        if size == 0:
            return '.'.join(labels) or '.', end if end is not None else pos + 1
        labels.append(data[pos + 1:pos + 1 + size].decode('ascii', 'replace'))
        pos += 1 + size


DNS_TYPES = {1: 'A', 2: 'NS', 5: 'CNAME', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS'}


def describe_dns(data: bytes, label: str = 'DNS') -> tuple[str, dict]:
    """A DNS query or answer in a few words, and the IPv4 addresses its answers name."""
    names, qname = {}, ''
    try:
        flags, questions, answers = struct.unpack('!HHH', data[2:8])
        pos, qtype = 12, 0
        for _ in range(questions):
            qname, pos = read_dns_name(data, pos)
            qtype = struct.unpack('!H', data[pos:pos + 2])[0]
            pos += 4
        if not flags & 0x8000:
            return f'{label} query {DNS_TYPES.get(qtype, qtype)} {qname}', names
        found, kinds = [], []
        for _ in range(answers):
            name, pos = read_dns_name(data, pos)
            rtype, _, _, size = struct.unpack('!HHLH', data[pos:pos + 10])
            rdata = data[pos + 10:pos + 10 + size]
            if len(rdata) < size:
                raise IndexError('cut short')
            if rtype == 1 and size == 4:
                names[ip_text(rdata)] = name
                found.append(ip_text(rdata))
            kinds.append(DNS_TYPES.get(rtype, str(rtype)))
            pos += 10 + size
            qname = qname or name
        if found:
            return f'{label} answer {qname}: {", ".join(found)}', names
        if kinds:
            return f'{label} answer {qname}: {len(kinds)} {kinds[0]} record{"s" if len(kinds) > 1 else ""}', names
        return f'{label} answer {qname}: no records' + (' (no such name)' if flags & 0x000F == 3 else ''), names
    except (IndexError, struct.error, ValueError):           # the message goes on past these bytes
        return (f'{label} answer {qname}' if qname else label), names


def describe_udp(u: UDP) -> tuple[str, dict]:
    ports = (u.src_port, u.dst_port)
    data = u.payload
    if 53 in ports:
        return describe_dns(data)
    if 5353 in ports:
        return describe_dns(data, 'mDNS')
    if 123 in ports and data:
        mode = data[0] & 0x07
        if mode == 4 and len(data) >= 48:               # the server's clock: seconds since 1900 and a fraction
            secs, frac = struct.unpack('!II', data[40:48])
            when = datetime.fromtimestamp(secs - 2_208_988_800 + frac / 2 ** 32, timezone.utc)
            return f'NTP answer: the time is {when:%H:%M:%S} UTC', {}
        return ('NTP: what time is it?' if mode == 3 else f'NTP, mode {mode}'), {}
    if data.startswith(TEXT_STARTS):
        return first_line(data), {}
    return f'{len(data)} bytes', {}

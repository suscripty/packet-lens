"""stats.py: count what the packets show, and write the summary at the end of a capture.

Done for you: Stats.__init__(), scans() and report(). Yours: TODO 5, Stats.add(). Run "python check.py"
after it.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone

from packets import ACK, FIN, RST, SYN, Packet

FLAG_ORDER = ['SYN', 'SYN-ACK', 'RST', 'FIN']


def size_text(n: int) -> str:
    """1234 gives '1.2 KB'."""
    if n < 1024:
        return f'{n:,} bytes'
    return f'{n / 1024:,.1f} KB' if n < 1024 ** 2 else f'{n / 1024 ** 2:,.1f} MB'


def port_list(ports: list[int], show: int = 6) -> str:
    text = ', '.join(str(p) for p in ports[:show])
    return text + (f' and {len(ports) - show} more' if len(ports) > show else '')


class Stats:
    def __init__(self):
        self.packets = 0                      # packets counted
        self.bytes = 0                        # their lengths on the wire, added up
        self.first = None                     # the earliest packet time seen, or None before the first
        self.last = None                      # the latest packet time seen
        self.links = Counter()                # what the frames carry: 'IPv4', 'ARP', 'IPv6', 'LLDP' -> packets
        self.vlans = Counter()                # VLAN id -> packets
        self.protocols = Counter()            # inside IPv4: 'TCP', 'UDP', 'ICMP', 'IGMP' -> packets
        self.talkers = Counter()              # IPv4 source address -> bytes it sent
        self.ports = Counter()                # ('TCP', 443) -> packets: the protocol and the lower port
        self.flags = Counter()                # 'SYN', 'SYN-ACK', 'RST', 'FIN' -> TCP packets
        self.unusual = Counter()              # 'cut short', 'IPv4 checksum wrong', 'fragment', 'malformed'
        self.syn_ports = defaultdict(set)     # (source, destination) -> the ports source sent a bare SYN to

    # -------------------------------------------------------------------------- TODO 5: count each packet
    def add(self, p: Packet) -> None:
        """Count one decoded packet:
        - packets one more; bytes p.length more; first and last the earliest and the latest p.time so far.
        - links[p.link]; vlans[p.eth.vlan] when the frame has a VLAN tag (p.eth exists, vlan is not None).
        - With an IPv4 header (p.ip): protocols[p.kind], and talkers[p.ip.src] grows by p.length.
        - With TCP or UDP (p.tcp or p.udp): ports[(p.kind, the lower of the two port numbers)]. The service
          is usually on the lower one: 443 against 50112, 53 against 52144.
        - TCP flags: 'SYN' for SYN without ACK, 'SYN-ACK' for both, 'RST' and 'FIN' for any packet with that
          flag. A SYN without ACK also adds its destination port to syn_ports[(p.ip.src, p.ip.dst)].
        - unusual: 'cut short' when p.captured < p.length, 'IPv4 checksum wrong' when checksum_ok is False,
          'fragment' when More Fragments is set or frag_offset is not 0, 'malformed' when p.error is set."""
        self.packets += 1
        self.bytes += p.length

        self.first = p.time if self.first is None else min(self.first, p.time)
        self.last = p.time if self.last is None else max(self.last, p.time)

        self.links[p.link] += 1

        if p.eth and p.eth.vlan is not None:
            self.vlans[p.eth.vlan] += 1

        if p.ip:
            self.protocols[p.kind] += 1
            self.talkers[p.ip.src] += p.length

        transport = p.tcp or p.udp

        if transport:
            service_port = min(transport.src_port, transport.dst_port)
            self.ports[(p.kind, service_port)] += 1

        if p.tcp and p.ip:
            flags = p.tcp.flags

            if flags & SYN:
                if flags & ACK:
                    self.flags['SYN-ACK'] += 1
                else:
                    self.flags['SYN'] += 1
                    self.syn_ports[(p.ip.src, p.ip.dst)].add(p.tcp.dst_port)

            if flags & RST:
                self.flags['RST'] += 1

            if flags & FIN:
                self.flags['FIN'] += 1

        if p.captured < p.length:
            self.unusual['cut short'] += 1

        if p.ip and not p.ip.checksum_ok:
            self.unusual['IPv4 checksum wrong'] += 1

        if p.ip and (p.ip.more_fragments or p.ip.frag_offset != 0):
            self.unusual['fragment'] += 1

        if p.error:
            self.unusual['malformed'] += 1
    def scans(self, min_ports: int = 10) -> list[tuple[str, str, list[int]]]:
        """(source, destination, ports) for each source that sent bare SYNs to at least min_ports different
        ports of one destination: the mark of a port scan. A browser opens many connections too, but to one
        or two ports. Most ports first."""
        found = [(src, dst, sorted(ports)) for (src, dst), ports in self.syn_ports.items()
                 if len(ports) >= min_ports]
        return sorted(found, key=lambda s: (-len(s[2]), s[0], s[1]))

    def report(self, names: dict | None = None, top: int = 5, read: int | None = None,
               matching: str = '') -> str:
        """The summary, as lines of text. names maps addresses to names learned from DNS answers."""
        names = names or {}
        title = 'Summary' + (f' of the packets that match {matching}' if matching else '')
        if not self.packets:
            return f'{title}\n  Packets    none' + (f' of {read:,} read' if read else '')
        lines = [title,
                 f'  Packets    {self.packets:,}' + (f' of {read:,} read' if read and read != self.packets else '')
                 + f', {size_text(self.bytes)} on the wire, over {self.last - self.first:,.1f} seconds',
                 f'  Started    {datetime.fromtimestamp(self.first, timezone.utc):%Y-%m-%d %H:%M:%S} UTC',
                 '  Carrying   ' + ', '.join(f'{name} {n}' for name, n in self.links.most_common())]
        if self.vlans:
            lines.append('  VLANs      ' + ', '.join(f'VLAN {v}: {n}' for v, n in sorted(self.vlans.items())))
        if self.protocols:
            lines.append('  In IPv4    ' + ', '.join(f'{name} {n}' for name, n in self.protocols.most_common()))
        if self.ports:
            lines.append('  Top ports  ' + ', '.join(f'{port}/{kind} {n}'
                                                     for (kind, port), n in self.ports.most_common(top)))
        if self.flags:
            lines.append('  TCP flags  ' + ', '.join(f'{f} {self.flags[f]}' for f in FLAG_ORDER if self.flags[f]))
        if self.talkers:
            lines.append('  Top talkers, by bytes sent')
            for addr, n in self.talkers.most_common(top):
                lines.append(f'    {addr:<16}{size_text(n):>10}  {names.get(addr, "")}'.rstrip())
        lines.append('  Unusual    ' + (', '.join(f'{what} {n}' for what, n in self.unusual.most_common())
                                        or 'nothing'))
        for src, dst, ports in self.scans():
            lines.append(f'  Port scan? {src} sent SYNs to {len(ports)} ports of {dst}: {port_list(ports)}')
        return '\n'.join(lines)

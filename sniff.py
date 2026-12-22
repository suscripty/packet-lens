"""sniff.py: Packet Lens, a command-line packet sniffer. Done for you: it uses your TODOs in packets.py,
stats.py and capture.py.

    python sniff.py data/office.pcap                          every packet in a capture file, then a summary
    python sniff.py data/office.pcap --summary                the summary only
    python sniff.py data/office.pcap --port 80 --payload 64   port 80 only, with each packet's first 64 bytes
    python sniff.py data/office.pcap --payload 32 --log office-log.txt      the same lines, kept in a log file
    python sniff.py --live --seconds 20 --log live-log.txt    listen to this computer's traffic (admin only)
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from capture import LINK_NAMES, NotPcap, PcapFile, PcapWriter, close_live, listen, open_live
from packets import Packet, decode, hexdump
from stats import Stats

PROTOCOLS = ['tcp', 'udp', 'icmp', 'igmp', 'arp', 'ipv6', 'lldp']
HEADER = f'{"No.":>5} {"Time":>8} {"Length":>6}  {"Source":<21} {"Destination":<21} {"Proto":<5} Info'


class Output:
    """Prints each line, and writes it to the log file too when there is one."""

    def __init__(self, log: str | None):
        self.file = open(log, 'w', encoding='utf-8', newline='\n') if log else None

    def __call__(self, text: str = '') -> None:
        print(text)
        if self.file:
            self.file.write(text + '\n')

    def close(self) -> None:
        if self.file:
            self.file.close()


def endpoint(p: Packet, side: str) -> str:
    """Where a packet comes from or goes to: address:port, an address, or a MAC address."""
    if p.ip:
        ends = p.tcp or p.udp
        address = p.ip.src if side == 'src' else p.ip.dst
        return f'{address}:{ends.src_port if side == "src" else ends.dst_port}' if ends else address
    if p.eth:
        return p.eth.src if side == 'src' else p.eth.dst
    return '-'


def packet_line(p: Packet, start: float) -> str:
    kind = p.kind if len(p.kind) <= 5 else 'other'
    text = (f'{p.number:>5} {p.time - start:>8.3f} {p.length:>6}  {endpoint(p, "src"):<21} '
            f'{endpoint(p, "dst"):<21} {kind:<5} {p.info}').rstrip()
    return text + (f'  [{"; ".join(p.notes)}]' if p.notes else '')


def matches(p: Packet, args) -> bool:
    if args.proto and p.kind.lower() != args.proto:
        return False
    ends = p.tcp or p.udp
    if args.port is not None and not (ends and args.port in (ends.src_port, ends.dst_port)):
        return False
    return not args.host or bool(p.ip and args.host in (p.ip.src, p.ip.dst))


def filters_text(args) -> str:
    parts = [f'{args.proto.upper()}' if args.proto else '', f'port {args.port}' if args.port is not None else '',
             f'host {args.host}' if args.host else '']
    return ', '.join(part for part in parts if part)


def run(args, out: Output) -> int:
    stats, names, read, start = Stats(), {}, 0, None

    def show(number: int, when: float, data: bytes, length: int, linktype: int) -> None:
        nonlocal read, start
        read += 1
        start = when if start is None else start
        p = decode(data, linktype, number, when, length)
        names.update(p.names)
        if not matches(p, args):
            return
        stats.add(p)
        if not args.summary:
            out(packet_line(p, start))
            for line in hexdump(p.payload, args.payload):
                out(line)

    if args.live:
        sock, linktype, where = open_live(args.interface)
        until = (f'for {args.seconds:g} seconds' if args.seconds else
                 f'until {args.count} packets have come' if args.count else 'until you press Ctrl+C')
        out(f'Packet Lens: listening on {where} {until}.')
        if not args.summary:
            out(HEADER)
        saved = PcapWriter(args.save, linktype) if args.save else None
        try:
            for number, (when, data) in enumerate(listen(sock, args.seconds, args.count), 1):
                if saved:
                    saved.write(when, data)
                show(number, when, data, len(data), linktype)
        except KeyboardInterrupt:
            out('Stopped with Ctrl+C.')
        finally:
            close_live(sock)
            if saved:
                saved.close()
                out(f'Saved {saved.count} packets to {Path(args.save).as_posix()}: Wireshark opens it.')
    else:
        source = PcapFile(args.file)
        out(f'Packet Lens: reading {Path(args.file).as_posix()} ({LINK_NAMES[source.linktype]}).')
        if not args.summary:
            out(HEADER)
        for record in source:
            if args.count and read >= args.count:
                break
            show(read + 1, record.time, record.data, record.length, source.linktype)
        if source.cut_off:
            out('The file ends in the middle of a packet: the capture stopped while saving it.')
    out()
    out(stats.report(names, read=read, matching=filters_text(args)))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Packet Lens: read packets from a capture file or from this '
                                                 "computer's network, show each one, and sum them up.")
    parser.add_argument('file', nargs='?', help='a pcap capture file to read, such as data/office.pcap')
    parser.add_argument('--live', action='store_true', help="listen to this computer's network (needs admin "
                                                            'rights)')
    parser.add_argument('--seconds', type=float, help='live: stop after this many seconds')
    parser.add_argument('--count', type=int, help='stop after this many packets')
    parser.add_argument('--interface', help='live: the address (Windows) or interface name (Linux) to listen on')
    parser.add_argument('--save', metavar='FILE', help='live: also save the packets to this pcap file')
    parser.add_argument('--proto', choices=PROTOCOLS, help='show and count only this protocol')
    parser.add_argument('--port', type=int, help='show and count only TCP or UDP packets to or from this port')
    parser.add_argument('--host', help='show and count only IPv4 packets to or from this address')
    parser.add_argument('--payload', type=int, default=0, metavar='N',
                        help="show the first N bytes of each packet's data (default 0: none)")
    parser.add_argument('--summary', action='store_true', help='show only the summary, not every packet')
    parser.add_argument('--log', metavar='FILE', help='also write everything shown to this text file')
    args = parser.parse_args(argv)
    if args.live == bool(args.file):
        parser.error('give a capture file to read, or --live to listen, but not both')
    if not args.live and (args.seconds or args.interface or args.save):
        parser.error('--seconds, --interface and --save work only with --live')
    out = Output(args.log)
    try:
        if args.log:
            command = ' '.join(['python', 'sniff.py'] + (argv if argv is not None else sys.argv[1:]))
            out(f'Packet Lens log, {datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC: {command}')
        return run(args, out)
    except NotPcap as err:
        out(f'Cannot read it: {err}.')
    except FileNotFoundError as err:
        out(f'Cannot read it: there is no file at {Path(err.filename or args.file).as_posix()}.')
    except OSError as err:
        if not args.live:
            out(f'Cannot read it: {(err.strerror or str(err)).rstrip(".")}.')
        elif isinstance(err, PermissionError) or getattr(err, 'winerror', None) == 10013:
            out('Cannot listen: live capture needs administrator rights. On Windows, open the terminal with '
                '"Run as administrator"; on Linux, use sudo. Or read the practice capture: python sniff.py '
                'data/office.pcap')
        else:
            out(f'Cannot listen: {str(err).rstrip(".")}.')
    finally:
        out.close()
        if args.log:
            print(f'Log saved to {Path(args.log).as_posix()}')
    return 1


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.exit(main())

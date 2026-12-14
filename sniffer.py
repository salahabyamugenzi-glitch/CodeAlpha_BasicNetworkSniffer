import argparse
import errno
import sys
from datetime import datetime


def format_payload(payload):
    """Return bounded printable-ASCII and hexadecimal previews."""
    payload_bytes = payload if isinstance(payload, bytes) else str(payload).encode("utf-8")
    if not payload_bytes:
        return "<empty>"

    max_bytes = 50
    snippet = payload_bytes[:max_bytes]
    printable = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in snippet)
    hexadecimal = snippet.hex(" ")
    suffix = f" ... (+{len(payload_bytes) - max_bytes} bytes)" if len(payload_bytes) > max_bytes else ""
    return f"ASCII: {printable!r} | HEX: {hexadecimal}{suffix}"


def get_protocol_name(packet, scapy):
    """Determine the most specific recognized network/transport protocol."""
    if packet.haslayer(scapy.ARP):
        return "ARP"
    if packet.haslayer(scapy.DNS):
        if packet.haslayer(scapy.TCP):
            return "DNS/TCP"
        if packet.haslayer(scapy.UDP):
            return "DNS/UDP"
        return "DNS"
    if packet.haslayer(scapy.TCP):
        return "TCP"
    if packet.haslayer(scapy.UDP):
        return "UDP"
    if packet.haslayer(scapy.ICMP):
        return "ICMP"
    if any(layer.__name__.startswith("ICMPv6") for layer in packet.layers()):
        return "ICMPv6"
    if packet.haslayer(scapy.IP):
        return "IPv4"
    if packet.haslayer(scapy.IPv6):
        return "IPv6"
    return "Other"


def analyze_packet(packet, scapy):
    """Extract useful link, network, transport, DNS, and payload details."""
    info = {
        "src": "N/A",
        "dst": "N/A",
        "address_type": "N/A",
        "src_mac": "N/A",
        "dst_mac": "N/A",
        "protocol": get_protocol_name(packet, scapy),
        "src_port": "N/A",
        "dst_port": "N/A",
        "payload": "N/A",
        "length": len(packet),
    }

    if packet.haslayer(scapy.Ether):
        info["src_mac"] = packet[scapy.Ether].src
        info["dst_mac"] = packet[scapy.Ether].dst

    if packet.haslayer(scapy.ARP):
        arp = packet[scapy.ARP]
        info["src"] = arp.psrc
        info["dst"] = arp.pdst
        info["address_type"] = "IP"
        info["src_mac"] = arp.hwsrc
        info["dst_mac"] = arp.hwdst
        operation = {1: "Request", 2: "Reply"}.get(arp.op, str(arp.op))
        info["payload"] = f"ARP {operation} (operation={arp.op})"
    elif packet.haslayer(scapy.IP):
        info["src"] = packet[scapy.IP].src
        info["dst"] = packet[scapy.IP].dst
        info["address_type"] = "IP"
    elif packet.haslayer(scapy.IPv6):
        info["src"] = packet[scapy.IPv6].src
        info["dst"] = packet[scapy.IPv6].dst
        info["address_type"] = "IP"

    if packet.haslayer(scapy.TCP):
        info["src_port"] = str(packet[scapy.TCP].sport)
        info["dst_port"] = str(packet[scapy.TCP].dport)
    elif packet.haslayer(scapy.UDP):
        info["src_port"] = str(packet[scapy.UDP].sport)
        info["dst_port"] = str(packet[scapy.UDP].dport)

    if packet.haslayer(scapy.DNS):
        dns = packet[scapy.DNS]
        direction = "response" if dns.qr else "query"
        query = ""
        if dns.qd is not None and getattr(dns.qd, "qname", None):
            qname = dns.qd.qname
            if isinstance(qname, bytes):
                qname = qname.decode("ascii", errors="replace")
            query = f" for {ascii(str(qname))}"
        info["payload"] = f"DNS {direction}{query}"
    elif packet.haslayer(scapy.Raw):
        info["payload"] = format_payload(packet[scapy.Raw].load)

    return info


def print_packet(info, count, timestamp, compact=False, summary=None):
    """Print packet details or a compact line, with an optional Scapy summary."""
    if compact:
        src = info["src"]
        dst = info["dst"]
        if src == "N/A":
            src = info["src_mac"]
        if dst == "N/A":
            dst = info["dst_mac"]
        if info["src_port"] != "N/A":
            if ":" in src:
                src = f"[{src}]:{info['src_port']}"
                dst = f"[{dst}]:{info['dst_port']}"
            else:
                src = f"{src}:{info['src_port']}"
                dst = f"{dst}:{info['dst_port']}"
        print(
            f"[{timestamp}] #{count} {info['protocol']:<8} "
            f"{src} -> {dst} | {info['payload']} | {info['length']} bytes"
        )
        if summary is not None:
            print(f"    Summary: {summary}")
        return

    print(f"\n{'=' * 60}")
    print(f"Packet #{count} | {timestamp}")
    print(f"{'=' * 60}")
    if info["address_type"] != "N/A":
        print(f"  Source {info['address_type']}:    {info['src']}")
        print(f"  Dest {info['address_type']}:      {info['dst']}")
    else:
        print(f"  Source:         {info['src']}")
        print(f"  Dest:           {info['dst']}")
    if info["src_mac"] != "N/A":
        print(f"  Source MAC:     {info['src_mac']}")
        print(f"  Dest MAC:       {info['dst_mac']}")
    print(f"  Protocol:       {info['protocol']}")
    if info["src_port"] != "N/A":
        print(f"  Source Port:    {info['src_port']}")
        print(f"  Dest Port:      {info['dst_port']}")
    if info["payload"] != "N/A":
        print(f"  Payload:        {info['payload']}")
    print(f"  Packet Size:    {info['length']} bytes")
    if summary is not None:
        print(f"  Summary:        {summary}")
    print(f"{'=' * 60}\n")


def main():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer with scapy")
    parser.add_argument(
        "--count", "-c",
        type=int,
        default=0,
        help="Number of packets to capture (0 = infinite, default: 0)",
    )
    parser.add_argument(
        "--filter", "-f",
        type=str,
        default="",
        help="BPF filter string (e.g., 'tcp', 'udp', 'port 80', default: capture all)",
    )
    parser.add_argument(
        "--interface", "-i",
        type=str,
        default="",
        help="Network interface to sniff on (default: default interface)",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Print each packet on one line",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Also print Scapy's built-in packet summary",
    )
    args = parser.parse_args()

    if args.count < 0:
        parser.error("--count must be zero or a positive integer")

    try:
        from scapy import all as scapy
    except ImportError:
        print("Error: scapy not found. Install with: pip install scapy", file=sys.stderr)
        sys.exit(1)

    packets_captured = 0

    def packet_handler(packet):
        nonlocal packets_captured
        packets_captured += 1
        timestamp = datetime.now().astimezone().isoformat(timespec="milliseconds")
        summary = packet.summary() if args.summary else None
        print_packet(
            analyze_packet(packet, scapy),
            packets_captured,
            timestamp,
            compact=args.compact,
            summary=summary,
        )

    try:
        print(f"Listening on interface: {args.interface if args.interface else '(default)'}")
        print(f"Filter: '{args.filter if args.filter else 'none (all traffic)'}'")
        print(f"Output: {'compact' if args.compact else 'detailed'}")
        print("Payload previews may contain private information.")
        if args.count == 0:
            print("Press Ctrl+C to stop.\n")
        else:
            print(f"Capturing up to {args.count} packet(s).\n")

        scapy.sniff(
            prn=packet_handler,
            count=args.count,
            filter=args.filter or None,
            store=0,
            iface=args.interface or None,
        )

        if args.count > 0:
            print(f"Captured {packets_captured} packet(s); requested count reached.")
    except KeyboardInterrupt:
        print(f"\nSniffer stopped by user. Total packets captured: {packets_captured}")
    except PermissionError as error:
        print(
            f"\nPacket capture permission denied: {error}\n"
            "Check your capture permissions and platform-specific packet-capture setup.",
            file=sys.stderr,
        )
        sys.exit(1)
    except OSError as error:
        if error.errno in (errno.EACCES, errno.EPERM):
            print(
                f"\nPacket capture permission denied: {error}\n"
                "Check your capture permissions and platform-specific packet-capture setup.",
                file=sys.stderr,
            )
        else:
            print(f"\nError during sniffing: {error}", file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        if any(
            phrase in str(error).casefold()
            for phrase in ("permission denied", "operation not permitted")
        ):
            print(
                f"\nPacket capture permission denied: {error}\n"
                "Check your capture permissions and platform-specific packet-capture setup.",
                file=sys.stderr,
            )
        else:
            print(f"\nError during sniffing: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

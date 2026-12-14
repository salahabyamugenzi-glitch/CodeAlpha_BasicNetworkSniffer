# Basic Network Sniffer using scapy

# Captures live network traffic and displays packet information including:
# Source/destination IP addresses
# Protocol types (TCP, UDP, ICMP, etc.)
# Payload data
# Port numbers for transport layers

# Usage:
# python3 sniffer.py [--count N] [--filter PROTO]

# Examples:
# python3 sniffer.py              # Capture indefinitely
# python3 sniffer.py --count 10 # Capture 10 packets then exit
# python3 sniffer.py --filter tcp  # Only capture TCP packets


import argparse
import sys
from datetime import datetime
from scapy.all import ARP, DNS, DNSQR, sniff, IP, IPv6, TCP, UDP, ICMP, Ether, Raw

def format_payload(payload):
    #Format payload data for display, handling non-text data gracefully.
    if isinstance(payload, bytes):
        try:
            # Try to decode as UTF-8 text
            text = payload.decode('utf-8', errors='replace')
            # Show first 100 chars, replace non-printable
            return text[:100] + ("..." if len(text) > 100 else "")
        except:
            # Show hex representation for binary data
            return payload[:50].hex() + ("..." if len(payload) > 50 else "")
    return str(payload)[:100] + ("..." if len(str(payload)) > 100 else "")

def get_protocol_name(packet):
    #Determine the transport layer protocol name.
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    return "Other"

def analyze_packet(packet):
    #Extract and display key information from a captured packet.
    # Initialize info dict
    info = {
        "src": "N/A",
        "dst": "N/A",
        "protocol": "N/A",
        "src_port": "N/A",
        "dst_port": "N/A",
        "payload": "N/A",
        "length": len(packet)
    }

    # Extract IP layer if present
    if packet.haslayer(IP):
        info["src"] = packet[IP].src
        info["dst"] = packet[IP].dst
        info["protocol"] = get_protocol_name(packet)

        # Extract transport layer ports
        if packet.haslayer(TCP):
            info["src_port"] = str(packet[TCP].sport)
            info["dst_port"] = str(packet[TCP].dport)
            # Extract payload if present
            if packet.haslayer(Raw):
                info["payload"] = format_payload(packet[Raw].load)
        elif packet.haslayer(UDP):
            info["src_port"] = str(packet[UDP].sport)
            info["dst_port"] = str(packet[UDP].dport)
            # Extract payload if present
            if packet.haslayer(Raw):
                info["payload"] = format_payload(packet[Raw].load)
        elif packet.haslayer(ICMP):
            info["payload"] = "ICMP packet (no payload displayed)"

    # If no IP layer but has Ether (e.g., ARP, other link-layer)
    elif packet.haslayer(Ether):
        info["src"] = packet[Ether].src
        info["dst"] = packet[Ether].dst
        info["protocol"] = "Non-IP"

    return info

def print_packet(info, count):
    #Print formatted packet information.
    # Clear line and print packet info (use \r for in-place updates or print fresh)
    print(f"\n{'='*60}")
    print(f"Packet #{count}")
    print(f"{'='*60}")
    print(f"  Source IP:     {info['src']}")
    print(f"  Dest IP:       {info['dst']}")
    print(f"  Protocol:      {info['protocol']}")
    if info['src_port'] != 'N/A':
        print(f"  Source Port:   {info['src_port']}")
        print(f"  Dest Port:     {info['dst_port']}")
    if info['payload'] != 'N/A':
        print(f"  Payload:       {info['payload']}")
    print(f"  Packet Size:   {info['length']} bytes")
    print(f"{'='*60}\n")

def check_privileges():
    #Check if we have sufficient privileges for packet capture.
    import os
    if os.geteuid() == 0:
        return True  # Running as root
    # Check if we can at least import scapy and do basic operations
    try:
        from scapy.all import get_if_list
        interfaces = get_if_list()
        # If we can list interfaces, we have basic access (may still need root for capture)
        return True
    except Exception:
        return False

def main():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer with scapy")
    parser.add_argument(
        "--count", "-c",
        type=int,
        default=0,
        help="Number of packets to capture (0 = infinite, default: 0)"
    )
    parser.add_argument(
        "--filter", "-f",
        type=str,
        default="",
        help="BPF filter string (e.g., 'tcp', 'udp', 'port 80', default: capture all)"
    )
    parser.add_argument(
        "--interface", "-i",
        type=str,
        default="",
        help="Network interface to sniff on (default: default interface)"
    )
    args = parser.parse_args()

    # Check scapy availability
    try:
        from scapy.all import ARP, DNS, DNSQR, sniff, IP, IPv6, TCP, UDP, ICMP, Ether, Raw
    except ImportError:
        print("❌ Error: scapy not found. Install with: pip install scapy")
        sys.exit(1)

    # Check privileges
    has_privs = check_privileges()
    if not has_privs:
        print("❌ Error: Insufficient privileges for packet capture.")
        print("   This script requires root/administrator access to capture packets")
        print("   using raw sockets (scapy's default mode).")
        print("   Solutions:")
        print("   1. Run with: sudo python3 sniffer.py")
        print("   2. On Linux: setcap cap_net_raw+ep sniffer.py (one-time setup)")
        print("   3. Use a container/virtual machine with proper privileges\n")
        sys.exit(1)

    # Count tracking
    packets_captured = 0

    def packet_handler(packet):
        nonlocal packets_captured
        packets_captured += 1

        # Analyze the packet
        info = analyze_packet(packet)

        # Print the packet information
        print_packet(info, packets_captured)

        # Stop if we've captured the desired number
        if args.count > 0 and packets_captured >= args.count:
            print(f"\n✅ Captured {packets_captured} packet(s). Exiting.")
            raise KeyboardInterrupt  # Clean exit

    try:
        print(f"🛰️  Listening on interface: {args.interface if args.interface else '(default)'}")
        print(f"🔍 Filter: '{args.filter if args.filter else 'none (all traffic)'}'")
        print("⏹️  Press Ctrl+C to stop early\n")

        # Start sniffing
        sniff(
            prn=packet_handler,
            filter=args.filter if args.filter else None,
            store=0,  # Don't store packets in memory (save resources)
            iface=args.interface if args.interface else None
        )

    except KeyboardInterrupt:
        print(f"\n\n🛑 Sniffer stopped by user.")
        print(f"   Total packets captured: {packets_captured}")
    except Exception as e:
        print(f"\n❌ Error during sniffing: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
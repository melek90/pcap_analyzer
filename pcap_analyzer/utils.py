"""
Stateless helper functions: formatting, entropy/domain math, and
packet-level predicates (protocol detection, TCP flag checks).

None of these touch the PCAPAnalyzer's state - they take a packet (or
plain value) in and return a plain value out, which makes them easy to
unit-test in isolation.
"""

import math
from collections import Counter

from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, Raw

from config import COMMON_PORTS


def format_bytes(value):
    """Convert bytes to a human-readable format."""

    if value < 1024:
        return f"{value:.2f} B"

    if value < 1024 ** 2:
        return f"{value / 1024:.2f} KB"

    if value < 1024 ** 3:
        return f"{value / (1024 ** 2):.2f} MB"

    return f"{value / (1024 ** 3):.2f} GB"

def format_duration(seconds):
    """Format a duration in seconds."""

    if seconds < 1:
        return f"{seconds * 1000:.2f} ms"

    if seconds < 60:
        return f"{seconds:.2f} s"

    minutes = int(seconds // 60)
    remaining = seconds % 60

    return f"{minutes}m {remaining:.2f}s"

def percentage(part, total):
    """Calculate percentage safely."""

    if total == 0:
        return 0.0

    return (part / total) * 100

def shannon_entropy(text):
    """Return Shannon entropy (bits/char) of a string."""

    if not text:
        return 0.0

    counts = Counter(text)
    length = len(text)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )

def registrable_domain(domain):
    """
    Very rough 'parent domain' approximation: last two labels.
    Not PSL-aware (doesn't know about co.uk etc.) but good enough
    to group subdomain churn under a single suspected parent zone.
    """

    labels = domain.strip(".").split(".")

    if len(labels) < 2:
        return domain

    return ".".join(labels[-2:])

def protocol_name(packet):
    """Return a readable protocol name."""

    if packet.haslayer(TCP):
        return "TCP"

    if packet.haslayer(UDP):
        return "UDP"

    if packet.haslayer(ICMP):
        return "ICMP"

    if packet.haslayer(ARP):
        return "ARP"

    if packet.haslayer(IPv6):
        return "IPv6"

    if packet.haslayer(IP):
        return "IP"

    return "Other"

def get_ip_addresses(packet):
    """Return source and destination IP addresses."""

    if packet.haslayer(IP):
        return packet[IP].src, packet[IP].dst

    if packet.haslayer(IPv6):
        return packet[IPv6].src, packet[IPv6].dst

    return None, None

def get_payload_size(packet):
    """Return approximate application payload size."""

    if packet.haslayer(Raw):
        return len(packet[Raw].load)

    return 0

def get_tcp_flags(packet):
    """Return TCP flags as a string."""

    if not packet.haslayer(TCP):
        return ""

    return str(packet[TCP].flags)

def get_tcp_flag_bits(packet):
    """Return raw integer TCP flag bits, or 0 if not TCP."""

    if not packet.haslayer(TCP):
        return 0

    return int(packet[TCP].flags)

def is_syn_only(packet):
    """Check whether packet is a SYN without ACK."""

    flags = get_tcp_flag_bits(packet)

    SYN = 0x02
    ACK = 0x10

    return bool(flags & SYN) and not bool(flags & ACK)

def is_syn_ack(packet):
    """Check whether packet is SYN+ACK."""

    flags = get_tcp_flag_bits(packet)

    SYN = 0x02
    ACK = 0x10

    return bool(flags & SYN) and bool(flags & ACK)

def is_rst(packet):
    """Check whether TCP packet contains RST."""

    return bool(get_tcp_flag_bits(packet) & 0x04)

def is_fin(packet):
    """Check whether TCP packet contains FIN."""

    return bool(get_tcp_flag_bits(packet) & 0x01)

def is_null_scan_packet(packet):
    """No flags set at all on a TCP segment - not legitimate traffic."""

    if not packet.haslayer(TCP):
        return False

    return get_tcp_flag_bits(packet) == 0x00

def is_fin_scan_packet(packet):
    """Only FIN set, nothing else (Nmap -sF)."""

    if not packet.haslayer(TCP):
        return False

    return get_tcp_flag_bits(packet) == 0x01

def is_xmas_scan_packet(packet):
    """FIN + PSH + URG set together (Nmap -sX)."""

    if not packet.haslayer(TCP):
        return False

    XMAS_MASK = 0x01 | 0x08 | 0x20  # FIN + PSH + URG

    return (get_tcp_flag_bits(packet) & XMAS_MASK) == XMAS_MASK

def service_from_port(port):
    """Return known service name from port."""

    return COMMON_PORTS.get(port, "Unknown")

def safe_timestamp(packet):
    """Get packet timestamp safely."""

    try:
        return float(packet.time)
    except Exception:
        return 0.0

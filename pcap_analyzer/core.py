"""
Core packet-walking and state-building for the PCAP analyzer.

PCAPAnalyzerCore is responsible for loading the capture and doing a
single pass over every packet, filling in counters, conversation maps,
and per-connection state (self.connections, self.dns_domains, etc).
It does NOT decide what's suspicious - that's detectors.py. Keeping the
two separate means you can add a new detection heuristic without ever
touching the parsing loop, and vice versa.
"""

from collections import Counter, defaultdict

from scapy.all import (
    rdpcap,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    ARP,
    DNS,
    DNSQR,
    Raw,
)

from config import COMMON_PORTS, DNS_QTYPES, PAYLOAD_SIGNATURES, SUSPICIOUS_USER_AGENTS
from utils import (
    safe_timestamp,
    protocol_name,
    get_ip_addresses,
    get_payload_size,
    get_tcp_flags,
    is_syn_only,
    is_syn_ack,
    is_rst,
    is_fin,
    is_null_scan_packet,
    is_fin_scan_packet,
    is_xmas_scan_packet,
    service_from_port,
    registrable_domain,
)


class PCAPAnalyzerCore:
    """
    Holds all analyzer state and the packet-parsing methods. Combined
    with DetectionMixin and ReportMixin (see analyzer.py) to form the
    full PCAPAnalyzer used by the CLI.
    """

    def __init__(self, pcap_path):

        self.pcap_path = pcap_path
        self.packets = []

        # Global statistics
        self.total_packets = 0
        self.total_bytes = 0

        self.first_timestamp = None
        self.last_timestamp = None

        # Protocol statistics
        self.protocols = Counter()

        # IP statistics
        self.source_packets = Counter()
        self.destination_packets = Counter()

        self.source_bytes = Counter()
        self.destination_bytes = Counter()

        # Ports
        self.destination_ports = Counter()
        self.source_ports = Counter()

        # TCP flags
        self.tcp_flags = Counter()

        # Packet sizes
        self.packet_sizes = []

        # Conversations
        self.conversations = defaultdict(
            lambda: {
                "packets": 0,
                "bytes": 0,
                "first": None,
                "last": None,
                "src_packets": 0,
                "dst_packets": 0,
                "src_bytes": 0,
                "dst_bytes": 0,
            }
        )

        # TCP connections
        self.connections = defaultdict(
            lambda: {
                "packets": 0,
                "bytes": 0,
                "payload_bytes": 0,
                "first": None,
                "last": None,

                "syn": 0,
                "syn_ack": 0,
                "ack": 0,
                "fin": 0,
                "rst": 0,

                "client": None,
                "server": None,

                "client_packets": 0,
                "server_packets": 0,

                "client_bytes": 0,
                "server_bytes": 0,

                "client_payload": 0,
                "server_payload": 0,

                "established": False,

                # timestamps of every packet in the connection, used
                # for beaconing / periodicity analysis
                "timestamps": [],
                "payload_sizes": [],

                # Fallback endpoint pair captured from the very first
                # packet seen for this connection, regardless of TCP
                # flags. Used when no SYN/SYN-ACK was captured (e.g.
                # mid-stream capture, or an all-PSH-ACK beacon-style
                # session) so client/server-dependent checks still work.
                "fallback_a": None,
                "fallback_b": None,
            }
        )

        # --- SYN (vertical) scan data ---
        self.syn_targets = defaultdict(set)          # (src,dst) -> {ports}
        self.syn_packets = defaultdict(int)           # (src,dst) -> count
        self.syn_first_seen = {}                      # (src,dst) -> ts
        self.syn_last_seen = {}                        # (src,dst) -> ts

        # --- Host sweep (horizontal) scan data ---
        self.sweep_targets = defaultdict(set)          # (src,port) -> {dst hosts}
        self.sweep_packets = defaultdict(int)

        # --- Stealth scan data ---
        self.null_scan = defaultdict(lambda: {"ports": set(), "count": 0})
        self.fin_scan = defaultdict(lambda: {"ports": set(), "count": 0})
        self.xmas_scan = defaultdict(lambda: {"ports": set(), "count": 0})

        # --- UDP scan data ---
        self.udp_targets = defaultdict(set)
        self.udp_packets = defaultdict(int)
        self.udp_sweep_targets = defaultdict(set)     # (src,port) -> {dst hosts}

        # ICMP
        self.icmp_sources = Counter()
        self.icmp_destinations = Counter()

        # DNS
        self.dns_queries = []
        self.dns_sources = Counter()
        self.dns_domains = Counter()
        self.dns_qtypes = Counter()
        self.dns_parent_domains = defaultdict(set)      # parent -> {full domains}
        self.dns_query_timestamps = defaultdict(list)   # src -> [ts]
        self.dns_responses_total = 0
        self.dns_nxdomain_total = 0

        # ARP
        self.arp_requests = Counter()
        self.arp_replies = Counter()
        self.arp_ip_to_macs = defaultdict(set)          # ip -> {mac}

        # HTTP
        self.http_requests = []

        # SSH
        self.ssh_connections = []

        # Payload signature hits
        self.payload_signature_hits = []

        # TLS / JA3
        self.tls_client_hellos = []   # list of dicts: src, dst, ja3, ja3_hash

        # Findings
        self.behavioral_findings = []
        self.security_findings = []

    def load(self):

        print(f"[+] Loading PCAP: {self.pcap_path}")

        self.packets = rdpcap(self.pcap_path)

        self.total_packets = len(self.packets)

        print(f"[+] Loaded {self.total_packets} packets")

    def analyze(self):

        print("[+] Analyzing packets...")

        for packet in self.packets:

            timestamp = safe_timestamp(packet)
            packet_size = len(packet)

            self.total_bytes += packet_size
            self.packet_sizes.append(packet_size)

            if self.first_timestamp is None:
                self.first_timestamp = timestamp

            self.last_timestamp = timestamp

            # Protocol
            proto = protocol_name(packet)
            self.protocols[proto] += 1

            # IP
            src_ip, dst_ip = get_ip_addresses(packet)

            if src_ip and dst_ip:

                self.source_packets[src_ip] += 1
                self.destination_packets[dst_ip] += 1

                self.source_bytes[src_ip] += packet_size
                self.destination_bytes[dst_ip] += packet_size

                conversation_key = (src_ip, dst_ip)

                conversation = self.conversations[conversation_key]

                conversation["packets"] += 1
                conversation["bytes"] += packet_size

                if conversation["first"] is None:
                    conversation["first"] = timestamp

                conversation["last"] = timestamp

                conversation["src_packets"] += 1
                conversation["src_bytes"] += packet_size

            # TCP
            if packet.haslayer(TCP):
                self.analyze_tcp(packet, src_ip, dst_ip, timestamp, packet_size)

            # UDP
            elif packet.haslayer(UDP):
                self.analyze_udp(packet, src_ip, dst_ip, timestamp, packet_size)

            # ICMP
            elif packet.haslayer(ICMP):
                self.analyze_icmp(packet, src_ip, dst_ip)

            # DNS
            if packet.haslayer(DNS):
                self.analyze_dns(packet, src_ip, dst_ip, timestamp)

            # ARP
            if packet.haslayer(ARP):
                self.analyze_arp(packet)

            # HTTP
            if packet.haslayer(TCP) and packet.haslayer(Raw):
                self.analyze_http(packet, src_ip, dst_ip)

            # Generic payload signature scanning (any TCP/UDP payload)
            if packet.haslayer(Raw):
                self.analyze_payload_signatures(packet, src_ip, dst_ip)

            # TLS ClientHello / JA3 (best-effort, TCP port 443 or with
            # a plausible TLS record header)
            if packet.haslayer(TCP) and packet.haslayer(Raw):
                self.analyze_tls_client_hello(packet, src_ip, dst_ip)

        print("[+] Packet analysis complete")

        self.detect_scans()
        self.detect_host_sweeps()
        self.detect_stealth_scans()
        self.detect_large_transfers()
        self.detect_icmp_anomalies()
        self.detect_dns_anomalies()
        self.detect_dns_tunneling()
        self.detect_rst_anomalies()
        self.detect_one_way_connections()
        self.detect_ssh_sessions()
        self.detect_beaconing()
        self.detect_arp_spoofing()
        self.detect_smb_anomalies()
        self.summarize_payload_signatures()
        self.summarize_ja3()

    def analyze_tcp(self, packet, src_ip, dst_ip, timestamp, packet_size):

        tcp = packet[TCP]

        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)

        self.destination_ports[dst_port] += 1
        self.source_ports[src_port] += 1

        flags = get_tcp_flags(packet)
        self.tcp_flags[flags] += 1

        payload_size = get_payload_size(packet)

        # ----------------------------------------------------
        # Connection identification
        # ----------------------------------------------------

        endpoint_a = (src_ip, src_port)
        endpoint_b = (dst_ip, dst_port)

        connection_key = tuple(sorted([endpoint_a, endpoint_b]))

        connection = self.connections[connection_key]

        connection["packets"] += 1
        connection["bytes"] += packet_size
        connection["payload_bytes"] += payload_size
        connection["timestamps"].append(timestamp)
        connection["payload_sizes"].append(payload_size)

        if connection["fallback_a"] is None:
            connection["fallback_a"] = endpoint_a
            connection["fallback_b"] = endpoint_b

        if connection["first"] is None:
            connection["first"] = timestamp

        connection["last"] = timestamp

        # ----------------------------------------------------
        # SYN (vertical scan tracking)
        # ----------------------------------------------------

        if is_syn_only(packet):

            connection["syn"] += 1

            if connection["client"] is None:
                connection["client"] = endpoint_a
                connection["server"] = endpoint_b

            key = (src_ip, dst_ip)

            self.syn_targets[key].add(dst_port)
            self.syn_packets[key] += 1

            if key not in self.syn_first_seen:
                self.syn_first_seen[key] = timestamp

            self.syn_last_seen[key] = timestamp

            # horizontal sweep tracking: same source, same port, many dsts
            self.sweep_targets[(src_ip, dst_port)].add(dst_ip)
            self.sweep_packets[(src_ip, dst_port)] += 1

        # ----------------------------------------------------
        # SYN-ACK
        # ----------------------------------------------------

        elif is_syn_ack(packet):

            connection["syn_ack"] += 1

            if connection["client"] is None:
                connection["server"] = endpoint_a
                connection["client"] = endpoint_b

        # ----------------------------------------------------
        # Stealth scans: NULL / FIN / Xmas
        # ----------------------------------------------------

        if is_null_scan_packet(packet):

            entry = self.null_scan[(src_ip, dst_ip)]
            entry["ports"].add(dst_port)
            entry["count"] += 1

        if is_fin_scan_packet(packet):

            entry = self.fin_scan[(src_ip, dst_ip)]
            entry["ports"].add(dst_port)
            entry["count"] += 1

        if is_xmas_scan_packet(packet):

            entry = self.xmas_scan[(src_ip, dst_ip)]
            entry["ports"].add(dst_port)
            entry["count"] += 1

        # ----------------------------------------------------
        # ACK
        # ----------------------------------------------------

        if int(tcp.flags) & 0x10:
            connection["ack"] += 1

        # ----------------------------------------------------
        # FIN / RST
        # ----------------------------------------------------

        if is_fin(packet):
            connection["fin"] += 1

        if is_rst(packet):
            connection["rst"] += 1

        # ----------------------------------------------------
        # Direction
        # ----------------------------------------------------

        if connection["client"] == endpoint_a:

            connection["client_packets"] += 1
            connection["client_bytes"] += packet_size
            connection["client_payload"] += payload_size

        elif connection["server"] == endpoint_a:

            connection["server_packets"] += 1
            connection["server_bytes"] += packet_size
            connection["server_payload"] += payload_size

        # ----------------------------------------------------
        # Established connection heuristic
        # ----------------------------------------------------

        if connection["syn"] > 0 and connection["syn_ack"] > 0:
            connection["established"] = True

    def analyze_udp(self, packet, src_ip, dst_ip, timestamp, packet_size):

        udp = packet[UDP]

        src_port = int(udp.sport)
        dst_port = int(udp.dport)

        self.destination_ports[dst_port] += 1
        self.source_ports[src_port] += 1

        self.udp_targets[(src_ip, dst_ip)].add(dst_port)
        self.udp_packets[(src_ip, dst_ip)] += 1

        self.udp_sweep_targets[(src_ip, dst_port)].add(dst_ip)

    def analyze_icmp(self, packet, src_ip, dst_ip):

        if src_ip:
            self.icmp_sources[src_ip] += 1

        if dst_ip:
            self.icmp_destinations[dst_ip] += 1

    def analyze_dns(self, packet, src_ip, dst_ip, timestamp):

        dns = packet[DNS]

        # DNS responses: track NXDOMAIN ratio regardless of query content
        if int(dns.qr) == 1:

            self.dns_responses_total += 1

            try:
                if int(dns.rcode) == 3:  # NXDOMAIN
                    self.dns_nxdomain_total += 1
            except Exception:
                pass

        if not dns.qd:
            return

        try:

            query_name = dns.qd.qname.decode(
                errors="ignore"
            ).rstrip(".")

            self.dns_queries.append(query_name)
            self.dns_domains[query_name] += 1

            qtype_num = int(dns.qd.qtype)
            qtype_name = DNS_QTYPES.get(qtype_num, str(qtype_num))
            self.dns_qtypes[qtype_name] += 1

            parent = registrable_domain(query_name)
            self.dns_parent_domains[parent].add(query_name)

            if src_ip:
                self.dns_sources[src_ip] += 1
                self.dns_query_timestamps[src_ip].append(timestamp)

        except Exception:
            pass

    def analyze_arp(self, packet):

        arp = packet[ARP]

        if arp.op == 1:
            self.arp_requests[arp.psrc] += 1

        elif arp.op == 2:
            self.arp_replies[arp.psrc] += 1

        try:
            self.arp_ip_to_macs[arp.psrc].add(arp.hwsrc)
        except Exception:
            pass

    def analyze_http(self, packet, src_ip, dst_ip):

        tcp = packet[TCP]

        if tcp.dport != 80 and tcp.sport != 80:
            return

        try:

            payload = bytes(packet[Raw].load)

            text = payload.decode(
                "utf-8",
                errors="ignore"
            )

            if text.startswith(
                (
                    "GET ",
                    "POST ",
                    "PUT ",
                    "DELETE ",
                    "HEAD ",
                    "OPTIONS ",
                    "PATCH ",
                )
            ):

                lines = text.splitlines()
                first_line = lines[0]

                user_agent = ""
                host_header = ""

                for line in lines[1:]:

                    lowered = line.lower()

                    if lowered.startswith("user-agent:"):
                        user_agent = line.split(":", 1)[1].strip()

                    elif lowered.startswith("host:"):
                        host_header = line.split(":", 1)[1].strip()

                request_record = {
                    "src": src_ip,
                    "dst": dst_ip,
                    "line": first_line,
                    "user_agent": user_agent,
                    "host": host_header,
                }

                self.http_requests.append(request_record)

                ua_lower = user_agent.lower()

                for marker in SUSPICIOUS_USER_AGENTS:

                    if marker in ua_lower:

                        self.security_findings.append(
                            {
                                "severity": "HIGH",
                                "type": "Suspicious HTTP User-Agent",
                                "description": (
                                    f"{src_ip} issued an HTTP request to "
                                    f"{dst_ip} with a User-Agent matching "
                                    f"known offensive-tooling patterns "
                                    f"('{marker}')."
                                ),
                                "evidence": (
                                    f"Request: {first_line}; "
                                    f"User-Agent: {user_agent}"
                                ),
                            }
                        )

                        break

                if not user_agent and first_line:

                    self.behavioral_findings.append(
                        {
                            "severity": "INFO",
                            "type": "HTTP Request Without User-Agent",
                            "description": (
                                f"{src_ip} sent an HTTP request to "
                                f"{dst_ip} without a User-Agent header, "
                                f"which is unusual for browser traffic "
                                f"and common in scripted tooling."
                            ),
                            "evidence": f"Request: {first_line}",
                        }
                    )

        except Exception:
            pass

    def analyze_payload_signatures(self, packet, src_ip, dst_ip):

        try:
            payload = bytes(packet[Raw].load)
        except Exception:
            return

        for signature, description in PAYLOAD_SIGNATURES:

            if signature in payload:

                dport = None
                sport = None

                if packet.haslayer(TCP):
                    dport = int(packet[TCP].dport)
                    sport = int(packet[TCP].sport)
                elif packet.haslayer(UDP):
                    dport = int(packet[UDP].dport)
                    sport = int(packet[UDP].sport)

                self.payload_signature_hits.append(
                    {
                        "src": src_ip,
                        "dst": dst_ip,
                        "sport": sport,
                        "dport": dport,
                        "signature": signature,
                        "description": description,
                    }
                )

    def analyze_tls_client_hello(self, packet, src_ip, dst_ip):
        """
        Very small, dependency-free TLS ClientHello parser used only to
        derive a JA3-style fingerprint. This is intentionally best-effort:
        malformed / fragmented records are silently skipped rather than
        raising, since this is a bonus signal, not the core analysis.
        """

        try:
            data = bytes(packet[Raw].load)
        except Exception:
            return

        # TLS record header: ContentType(1)=0x16 Handshake,
        # Version(2), Length(2)
        if len(data) < 6 or data[0] != 0x16:
            return

        if data[5] != 0x01:  # HandshakeType = ClientHello
            return

        try:
            pos = 5
            handshake_len = int.from_bytes(data[pos + 1:pos + 4], "big")
            pos += 4  # handshake type(1) + length(3)

            client_version = int.from_bytes(data[pos:pos + 2], "big")
            pos += 2

            pos += 32  # random

            session_id_len = data[pos]
            pos += 1 + session_id_len

            cipher_suites_len = int.from_bytes(data[pos:pos + 2], "big")
            pos += 2

            cipher_suites = []
            for i in range(0, cipher_suites_len, 2):
                cipher_suites.append(
                    int.from_bytes(data[pos + i:pos + i + 2], "big")
                )
            pos += cipher_suites_len

            compression_len = data[pos]
            pos += 1 + compression_len

            extensions = []
            elliptic_curves = []
            ec_point_formats = []

            if pos < len(data):

                ext_total_len = int.from_bytes(data[pos:pos + 2], "big")
                pos += 2
                ext_end = pos + ext_total_len

                while pos + 4 <= ext_end and pos + 4 <= len(data):

                    ext_type = int.from_bytes(data[pos:pos + 2], "big")
                    ext_len = int.from_bytes(data[pos + 2:pos + 4], "big")
                    ext_data = data[pos + 4:pos + 4 + ext_len]

                    extensions.append(ext_type)

                    if ext_type == 0x0A and len(ext_data) >= 2:  # supported_groups
                        list_len = int.from_bytes(ext_data[0:2], "big")
                        body = ext_data[2:2 + list_len]
                        for i in range(0, len(body), 2):
                            elliptic_curves.append(
                                int.from_bytes(body[i:i + 2], "big")
                            )

                    if ext_type == 0x0B and len(ext_data) >= 1:  # ec_point_formats
                        list_len = ext_data[0]
                        body = ext_data[1:1 + list_len]
                        ec_point_formats.extend(list(body))

                    pos += 4 + ext_len

            ja3_string = "{},{},{},{},{}".format(
                client_version,
                "-".join(str(c) for c in cipher_suites),
                "-".join(str(e) for e in extensions),
                "-".join(str(c) for c in elliptic_curves),
                "-".join(str(f) for f in ec_point_formats),
            )

            import hashlib

            ja3_hash = hashlib.md5(ja3_string.encode()).hexdigest()

            self.tls_client_hellos.append(
                {
                    "src": src_ip,
                    "dst": dst_ip,
                    "ja3": ja3_string,
                    "ja3_hash": ja3_hash,
                }
            )

        except Exception:
            # Truncated / fragmented / malformed ClientHello - skip quietly
            return

    def get_services(self):

        services = Counter()

        for port, count in self.destination_ports.items():

            service = service_from_port(port)

            services[(port, service)] += count

        return services

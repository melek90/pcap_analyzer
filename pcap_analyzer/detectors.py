"""
Detection heuristics for the PCAP analyzer.

DetectionMixin reads the state that PCAPAnalyzerCore built up (self.
connections, self.syn_targets, self.dns_domains, etc) and turns it into
behavioral_findings / security_findings entries. Nothing in here parses
raw packets except detect_rst_anomalies, which re-walks self.packets
once to get an exact RST count.

Each detect_*()/summarize_*() method is independent of the others, so
new heuristics can be added as new methods without touching existing
ones.
"""

import statistics
from collections import Counter, defaultdict

from scapy.all import TCP

from config import (
    SYN_SCAN_PORT_THRESHOLD,
    SYN_SCAN_PACKET_THRESHOLD,
    UDP_SCAN_PORT_THRESHOLD,
    HOST_SWEEP_HOST_THRESHOLD,
    STEALTH_SCAN_PACKET_THRESHOLD,
    FAST_SCAN_PPS_THRESHOLD,
    SLOW_SCAN_MIN_SPAN,
    SLOW_SCAN_MIN_PORTS,
    LARGE_TRANSFER_THRESHOLD,
    ICMP_PACKET_THRESHOLD,
    RST_PACKET_THRESHOLD,
    RST_RATIO_THRESHOLD,
    DNS_QUERY_THRESHOLD,
    DNS_UNIQUE_DOMAIN_THRESHOLD,
    DNS_LONG_DOMAIN_THRESHOLD,
    DNS_ENTROPY_THRESHOLD,
    DNS_ENTROPY_MIN_LABEL_LEN,
    DNS_SUBDOMAIN_CHURN_THRESHOLD,
    DNS_TXT_NULL_RATIO_THRESHOLD,
    DNS_NXDOMAIN_RATIO_THRESHOLD,
    DNS_HIGH_RATE_QPS_THRESHOLD,
    ONE_WAY_MIN_PACKETS,
    BEACON_MIN_PACKETS,
    BEACON_MIN_DURATION,
    BEACON_MAX_CV,
    BEACON_MAX_AVG_PAYLOAD,
    ARP_MAC_FLIP_THRESHOLD,
    SMB_PORT,
    SMB_HIGH_PPS_THRESHOLD,
)
from utils import format_bytes, format_duration, percentage, shannon_entropy, service_from_port, is_rst


class DetectionMixin:
    """
    Mixed into PCAPAnalyzer alongside PCAPAnalyzerCore. Relies entirely
    on attributes set up by PCAPAnalyzerCore.__init__ and populated by
    PCAPAnalyzerCore.analyze() - it is not usable on its own.
    """

    def detect_scans(self):

        for (src, dst), ports in self.syn_targets.items():

            syn_count = self.syn_packets[(src, dst)]
            unique_ports = len(ports)

            first_seen = self.syn_first_seen.get((src, dst))
            last_seen = self.syn_last_seen.get((src, dst))
            span = (last_seen - first_seen) if (first_seen is not None and last_seen is not None) else 0
            pps = (syn_count / span) if span > 0 else float(syn_count)

            if (
                unique_ports >= SYN_SCAN_PORT_THRESHOLD
                and syn_count >= SYN_SCAN_PACKET_THRESHOLD
            ):

                sample_ports = sorted(ports)[:20]

                speed_note = ""

                if span > 0 and pps >= FAST_SCAN_PPS_THRESHOLD:
                    speed_note = f" Traffic was aggressive (~{pps:.1f} pkt/s), consistent with a fast automated scan."
                elif span >= SLOW_SCAN_MIN_SPAN and unique_ports >= SLOW_SCAN_MIN_PORTS:
                    speed_note = f" Traffic was spread over {format_duration(span)}, consistent with a slow/evasive scan (e.g. Nmap -T1/-T2 or --scan-delay)."

                self.security_findings.append(
                    {
                        "severity": "HIGH",
                        "type": "TCP SYN Scan",
                        "description": (
                            f"{src} sent {syn_count} SYN packets "
                            f"to {dst} across {unique_ports} "
                            f"unique destination ports."
                            f"{speed_note}"
                        ),
                        "evidence": (
                            f"Target: {dst}; "
                            f"Ports: {sample_ports}; "
                            f"Span: {format_duration(span)}"
                        ),
                    }
                )

            else:

                if unique_ports >= 5:

                    self.behavioral_findings.append(
                        {
                            "severity": "INFO",
                            "type": "Multiple TCP Connection Attempts",
                            "description": (
                                f"{src} contacted {dst} on "
                                f"{unique_ports} destination ports."
                            ),
                            "evidence": f"SYN packets: {syn_count}",
                        }
                    )

        # ----------------------------------------------------
        # UDP scans (vertical)
        # ----------------------------------------------------

        for (src, dst), ports in self.udp_targets.items():

            packet_count = self.udp_packets[(src, dst)]
            unique_ports = len(ports)

            if unique_ports >= UDP_SCAN_PORT_THRESHOLD:

                sample_ports = sorted(ports)[:20]

                self.security_findings.append(
                    {
                        "severity": "HIGH",
                        "type": "UDP Scan",
                        "description": (
                            f"{src} sent UDP traffic to {dst} "
                            f"across {unique_ports} unique ports."
                        ),
                        "evidence": (
                            f"Packets: {packet_count}; "
                            f"Ports: {sample_ports}"
                        ),
                    }
                )

    def detect_host_sweeps(self):

        for (src, port), hosts in self.sweep_targets.items():

            if len(hosts) >= HOST_SWEEP_HOST_THRESHOLD:

                sample_hosts = sorted(hosts)[:20]

                self.security_findings.append(
                    {
                        "severity": "HIGH",
                        "type": "TCP Host Sweep (Horizontal Scan)",
                        "description": (
                            f"{src} sent SYN packets to port {port} "
                            f"on {len(hosts)} distinct destination hosts, "
                            f"consistent with host/subnet discovery "
                            f"(e.g. `nmap -p{port} <subnet>`)."
                        ),
                        "evidence": (
                            f"Packets: {self.sweep_packets[(src, port)]}; "
                            f"Sample targets: {sample_hosts}"
                        ),
                    }
                )

        for (src, port), hosts in self.udp_sweep_targets.items():

            if len(hosts) >= HOST_SWEEP_HOST_THRESHOLD:

                sample_hosts = sorted(hosts)[:20]

                self.security_findings.append(
                    {
                        "severity": "MEDIUM",
                        "type": "UDP Host Sweep (Horizontal Scan)",
                        "description": (
                            f"{src} sent UDP traffic to port {port} "
                            f"on {len(hosts)} distinct destination hosts."
                        ),
                        "evidence": f"Sample targets: {sample_hosts}",
                    }
                )

    def detect_stealth_scans(self):

        stealth_sets = [
            (self.null_scan, "TCP NULL Scan", "no TCP flags set (Nmap -sN)"),
            (self.fin_scan, "TCP FIN Scan", "only the FIN flag set (Nmap -sF)"),
            (self.xmas_scan, "TCP Xmas Scan", "FIN+PSH+URG flags set (Nmap -sX)"),
        ]

        for data, label, description_suffix in stealth_sets:

            for (src, dst), entry in data.items():

                if entry["count"] >= STEALTH_SCAN_PACKET_THRESHOLD:

                    sample_ports = sorted(entry["ports"])[:20]

                    self.security_findings.append(
                        {
                            "severity": "HIGH",
                            "type": label,
                            "description": (
                                f"{src} sent {entry['count']} TCP segments "
                                f"to {dst} with {description_suffix} across "
                                f"{len(entry['ports'])} ports. This flag "
                                f"combination essentially never occurs in "
                                f"normal traffic and is a strong indicator "
                                f"of a stealth port scan."
                            ),
                            "evidence": (
                                f"Ports: {sample_ports}"
                            ),
                        }
                    )

    def detect_large_transfers(self):

        for key, connection in self.connections.items():

            client = connection["client"] or connection["fallback_a"]
            server = connection["server"] or connection["fallback_b"]

            if not client or not server:
                continue

            client_payload = connection["client_payload"]
            server_payload = connection["server_payload"]

            if client_payload >= LARGE_TRANSFER_THRESHOLD:

                self.security_findings.append(
                    {
                        "severity": "MEDIUM",
                        "type": "Large Outbound Transfer",
                        "description": (
                            f"{client[0]} sent "
                            f"{format_bytes(client_payload)} "
                            f"of TCP application payload to "
                            f"{server[0]}:{server[1]}."
                        ),
                        "evidence": (
                            f"Packets: {connection['client_packets']}; "
                            f"Service: {service_from_port(server[1])}"
                        ),
                    }
                )

            if server_payload >= LARGE_TRANSFER_THRESHOLD:

                self.behavioral_findings.append(
                    {
                        "severity": "INFO",
                        "type": "Large Inbound Transfer",
                        "description": (
                            f"{server[0]} sent "
                            f"{format_bytes(server_payload)} "
                            f"of TCP application payload to "
                            f"{client[0]}."
                        ),
                        "evidence": (
                            f"Packets: {connection['server_packets']}; "
                            f"Service: {service_from_port(server[1])}"
                        ),
                    }
                )

    def detect_icmp_anomalies(self):

        total_icmp = sum(self.icmp_sources.values())

        if total_icmp >= ICMP_PACKET_THRESHOLD:

            top_sources = self.icmp_sources.most_common(5)

            self.security_findings.append(
                {
                    "severity": "MEDIUM",
                    "type": "High ICMP Activity",
                    "description": (
                        f"The capture contains {total_icmp} "
                        f"ICMP packets."
                    ),
                    "evidence": (
                        f"Top sources: {top_sources}"
                    ),
                }
            )

    def detect_dns_anomalies(self):

        total_queries = len(self.dns_queries)

        unique_domains = len(self.dns_domains)

        if total_queries >= DNS_QUERY_THRESHOLD:

            self.behavioral_findings.append(
                {
                    "severity": "INFO",
                    "type": "High DNS Query Volume",
                    "description": (
                        f"{total_queries} DNS queries were "
                        f"observed during the capture."
                    ),
                    "evidence": (
                        f"Unique domains: {unique_domains}"
                    ),
                }
            )

        long_domains = [
            domain
            for domain in self.dns_domains
            if len(domain) >= DNS_LONG_DOMAIN_THRESHOLD
        ]

        if long_domains:

            self.security_findings.append(
                {
                    "severity": "MEDIUM",
                    "type": "Unusually Long DNS Domains",
                    "description": (
                        f"{len(long_domains)} DNS domain names "
                        f"were unusually long."
                    ),
                    "evidence": (
                        f"Examples: {long_domains[:10]}"
                    ),
                }
            )

        if unique_domains >= DNS_UNIQUE_DOMAIN_THRESHOLD:

            self.security_findings.append(
                {
                    "severity": "MEDIUM",
                    "type": "High DNS Domain Diversity",
                    "description": (
                        f"{unique_domains} unique DNS domains "
                        f"were observed."
                    ),
                    "evidence": (
                        "High domain diversity can be legitimate, "
                        "but may also warrant investigation."
                    ),
                }
            )

    def detect_dns_tunneling(self):

        # ----------------------------------------------------
        # Entropy of leftmost label
        # ----------------------------------------------------

        high_entropy_domains = []

        for domain in self.dns_domains:

            label = domain.split(".")[0]

            if len(label) < DNS_ENTROPY_MIN_LABEL_LEN:
                continue

            score = shannon_entropy(label)

            if score >= DNS_ENTROPY_THRESHOLD:
                high_entropy_domains.append((domain, round(score, 2)))

        if high_entropy_domains:

            high_entropy_domains.sort(key=lambda x: x[1], reverse=True)

            self.security_findings.append(
                {
                    "severity": "HIGH",
                    "type": "High-Entropy DNS Subdomains (Possible Tunneling)",
                    "description": (
                        f"{len(high_entropy_domains)} DNS queries used "
                        f"subdomain labels with entropy at or above "
                        f"{DNS_ENTROPY_THRESHOLD} bits/char, consistent "
                        f"with base32/base64-encoded data embedded in "
                        f"DNS queries (a common DNS tunneling technique, "
                        f"e.g. iodine, dnscat2)."
                    ),
                    "evidence": f"Examples (domain, entropy): {high_entropy_domains[:10]}",
                }
            )

        # ----------------------------------------------------
        # Query type distribution (TXT/NULL heavy = tunneling-friendly)
        # ----------------------------------------------------

        total_typed_queries = sum(self.dns_qtypes.values())

        if total_typed_queries > 0:

            txt_null_count = self.dns_qtypes.get("TXT", 0) + self.dns_qtypes.get("NULL", 0)
            ratio = txt_null_count / total_typed_queries

            if ratio >= DNS_TXT_NULL_RATIO_THRESHOLD and txt_null_count >= 10:

                self.security_findings.append(
                    {
                        "severity": "MEDIUM",
                        "type": "Abnormal DNS Query Type Distribution",
                        "description": (
                            f"TXT/NULL records made up "
                            f"{ratio * 100:.1f}% of typed DNS queries "
                            f"({txt_null_count}/{total_typed_queries}). "
                            f"These record types carry more data per "
                            f"query than A/AAAA and are disproportionately "
                            f"used by DNS tunneling tools."
                        ),
                        "evidence": f"Query type breakdown: {dict(self.dns_qtypes)}",
                    }
                )

        # ----------------------------------------------------
        # Subdomain churn under a single parent domain
        # ----------------------------------------------------

        for parent, subdomains in self.dns_parent_domains.items():

            if len(subdomains) >= DNS_SUBDOMAIN_CHURN_THRESHOLD:

                sample = sorted(subdomains)[:10]

                self.security_findings.append(
                    {
                        "severity": "HIGH",
                        "type": "High DNS Subdomain Churn (Possible Tunneling)",
                        "description": (
                            f"{len(subdomains)} unique subdomains were "
                            f"queried under a single parent domain "
                            f"'{parent}'. Tunneling tools typically encode "
                            f"outbound data as a constantly-changing "
                            f"subdomain label under one attacker-controlled "
                            f"zone."
                        ),
                        "evidence": f"Sample subdomains: {sample}",
                    }
                )

        # ----------------------------------------------------
        # Sustained high query rate per source
        # ----------------------------------------------------

        for src, timestamps in self.dns_query_timestamps.items():

            if len(timestamps) < 20:
                continue

            span = max(timestamps) - min(timestamps)

            if span <= 0:
                continue

            qps = len(timestamps) / span

            if qps >= DNS_HIGH_RATE_QPS_THRESHOLD:

                self.behavioral_findings.append(
                    {
                        "severity": "INFO",
                        "type": "Sustained High-Rate DNS Queries",
                        "description": (
                            f"{src} issued DNS queries at a sustained "
                            f"rate of ~{qps:.2f} queries/sec over "
                            f"{format_duration(span)}. This is faster "
                            f"than typical interactive browsing lookups "
                            f"and can indicate tunneling, beaconing, or "
                            f"automated resolution."
                        ),
                        "evidence": f"Total queries: {len(timestamps)}",
                    }
                )

        # ----------------------------------------------------
        # NXDOMAIN ratio
        # ----------------------------------------------------

        if self.dns_responses_total >= 20:

            nx_ratio = self.dns_nxdomain_total / self.dns_responses_total

            if nx_ratio >= DNS_NXDOMAIN_RATIO_THRESHOLD:

                self.security_findings.append(
                    {
                        "severity": "MEDIUM",
                        "type": "High NXDOMAIN Ratio",
                        "description": (
                            f"{nx_ratio * 100:.1f}% of DNS responses "
                            f"({self.dns_nxdomain_total}/"
                            f"{self.dns_responses_total}) were NXDOMAIN. "
                            f"Domain generation algorithms (DGA) and some "
                            f"tunneling implementations produce a high "
                            f"rate of non-existent domain lookups."
                        ),
                        "evidence": "See DNS section for query samples.",
                    }
                )

    def detect_rst_anomalies(self):

        total_tcp = self.protocols["TCP"]

        total_rst = sum(
            1
            for packet in self.packets
            if packet.haslayer(TCP)
            and is_rst(packet)
        )

        if (
            total_rst >= RST_PACKET_THRESHOLD
            and total_tcp > 0
            and total_rst / total_tcp >= RST_RATIO_THRESHOLD
        ):

            self.security_findings.append(
                {
                    "severity": "MEDIUM",
                    "type": "High TCP RST Activity",
                    "description": (
                        f"{total_rst} TCP packets contained RST "
                        f"flags out of {total_tcp} TCP packets."
                    ),
                    "evidence": (
                        f"RST ratio: "
                        f"{percentage(total_rst, total_tcp):.2f}%"
                    ),
                }
            )

    def detect_one_way_connections(self):

        for key, connection in self.connections.items():

            if connection["packets"] < ONE_WAY_MIN_PACKETS:
                continue

            client_packets = connection["client_packets"]
            server_packets = connection["server_packets"]

            if client_packets == 0 or server_packets == 0:

                endpoint_a, endpoint_b = key

                self.behavioral_findings.append(
                    {
                        "severity": "INFO",
                        "type": "One-Way TCP Traffic",
                        "description": (
                            f"TCP communication between "
                            f"{endpoint_a} and {endpoint_b} "
                            f"is one-way."
                        ),
                        "evidence": (
                            f"Packets: {connection['packets']}; "
                            f"Bytes: {format_bytes(connection['bytes'])}"
                        ),
                    }
                )

    def detect_beaconing(self):

        for key, connection in self.connections.items():

            client = connection["client"] or connection["fallback_a"]
            server = connection["server"] or connection["fallback_b"]

            if not client or not server:
                continue

            timestamps = sorted(connection["timestamps"])

            if len(timestamps) < BEACON_MIN_PACKETS:
                continue

            duration = timestamps[-1] - timestamps[0]

            if duration < BEACON_MIN_DURATION:
                continue

            intervals = [
                timestamps[i + 1] - timestamps[i]
                for i in range(len(timestamps) - 1)
                if timestamps[i + 1] - timestamps[i] > 0
            ]

            if len(intervals) < 5:
                continue

            mean_interval = statistics.mean(intervals)

            if mean_interval <= 0:
                continue

            stdev_interval = statistics.pstdev(intervals)
            coeff_variation = stdev_interval / mean_interval

            payload_sizes = connection["payload_sizes"]
            avg_payload = statistics.mean(payload_sizes) if payload_sizes else 0

            if (
                coeff_variation <= BEACON_MAX_CV
                and avg_payload <= BEACON_MAX_AVG_PAYLOAD
            ):

                self.security_findings.append(
                    {
                        "severity": "HIGH",
                        "type": "Possible C2 Beaconing",
                        "description": (
                            f"Connection between {client[0]} and "
                            f"{server[0]}:{server[1]} shows highly "
                            f"regular timing (interval mean "
                            f"{mean_interval:.2f}s, coefficient of "
                            f"variation {coeff_variation:.2f}) with small "
                            f"average payloads ({avg_payload:.0f} bytes) "
                            f"over {format_duration(duration)}. This "
                            f"pattern is characteristic of malware/C2 "
                            f"beaconing rather than normal interactive "
                            f"or bulk-transfer traffic."
                        ),
                        "evidence": (
                            f"Packets: {connection['packets']}; "
                            f"Service: {service_from_port(server[1])}"
                        ),
                    }
                )

    def detect_arp_spoofing(self):

        for ip, macs in self.arp_ip_to_macs.items():

            if len(macs) >= ARP_MAC_FLIP_THRESHOLD:

                self.security_findings.append(
                    {
                        "severity": "HIGH",
                        "type": "Possible ARP Spoofing",
                        "description": (
                            f"IP address {ip} was seen advertised by "
                            f"{len(macs)} different MAC addresses in ARP "
                            f"traffic. Multiple MACs claiming the same IP "
                            f"is a classic indicator of ARP "
                            f"cache poisoning/spoofing."
                        ),
                        "evidence": f"MAC addresses: {sorted(macs)}",
                    }
                )

    def detect_smb_anomalies(self):

        for key, connection in self.connections.items():

            client = connection["client"]
            server = connection["server"]

            if not client or not server:
                continue

            if server[1] != SMB_PORT and client[1] != SMB_PORT:
                continue

            duration = 0

            if connection["first"] is not None and connection["last"] is not None:
                duration = connection["last"] - connection["first"]

            if duration <= 0 or connection["packets"] < 20:
                continue

            pps = connection["packets"] / duration

            if pps >= SMB_HIGH_PPS_THRESHOLD:

                self.security_findings.append(
                    {
                        "severity": "MEDIUM",
                        "type": "High-Rate SMB Traffic",
                        "description": (
                            f"SMB (port {SMB_PORT}) traffic between "
                            f"{client[0]} and {server[0]} occurred at "
                            f"~{pps:.1f} packets/sec, well above typical "
                            f"interactive file-share usage. Worth "
                            f"correlating with known SMB exploitation "
                            f"patterns (e.g. EternalBlue-style traffic)."
                        ),
                        "evidence": (
                            f"Packets: {connection['packets']}; "
                            f"Duration: {format_duration(duration)}"
                        ),
                    }
                )

    def detect_ssh_sessions(self):

        for key, connection in self.connections.items():

            endpoint_a, endpoint_b = key

            if endpoint_a[1] != 22 and endpoint_b[1] != 22:
                continue

            if endpoint_a[1] == 22:

                server = endpoint_a
                client = endpoint_b

            else:

                server = endpoint_b
                client = endpoint_a

            duration = 0

            if (
                connection["first"] is not None
                and connection["last"] is not None
            ):
                duration = (
                    connection["last"]
                    - connection["first"]
                )

            ssh_info = {
                "client": client[0],
                "client_port": client[1],
                "server": server[0],
                "server_port": server[1],
                "packets": connection["packets"],
                "bytes": connection["bytes"],
                "client_bytes": connection["client_bytes"],
                "server_bytes": connection["server_bytes"],
                "client_payload": connection["client_payload"],
                "server_payload": connection["server_payload"],
                "duration": duration,
                "established": connection["established"],
                "syn": connection["syn"],
                "syn_ack": connection["syn_ack"],
                "fin": connection["fin"],
                "rst": connection["rst"],
            }

            self.ssh_connections.append(ssh_info)

            self.behavioral_findings.append(
                {
                    "severity": "INFO",
                    "type": "SSH Session Detected",
                    "description": (
                        f"SSH communication detected between "
                        f"{client[0]} and {server[0]}:{server[1]}."
                    ),
                    "evidence": (
                        f"Packets: {connection['packets']}; "
                        f"Traffic: {format_bytes(connection['bytes'])}; "
                        f"Duration: {format_duration(duration)}; "
                        f"Established: "
                        f"{'YES' if connection['established'] else 'NO'}"
                    ),
                }
            )

        # Many short-lived SSH connections from one source against one
        # server is a classic brute-force signature.
        ssh_attempts_by_pair = Counter()

        for ssh in self.ssh_connections:
            ssh_attempts_by_pair[(ssh["client"], ssh["server"])] += 1

        for (client_ip, server_ip), count in ssh_attempts_by_pair.items():

            if count >= 10:

                self.security_findings.append(
                    {
                        "severity": "HIGH",
                        "type": "Possible SSH Brute Force",
                        "description": (
                            f"{client_ip} opened {count} separate SSH "
                            f"connections to {server_ip}, consistent "
                            f"with automated credential brute-forcing "
                            f"(e.g. Hydra, Metasploit ssh_login)."
                        ),
                        "evidence": f"Connection count: {count}",
                    }
                )

    def summarize_payload_signatures(self):

        if not self.payload_signature_hits:
            return

        grouped = defaultdict(list)

        for hit in self.payload_signature_hits:
            grouped[hit["description"]].append(hit)

        for description, hits in grouped.items():

            sample = hits[:5]

            sample_str = "; ".join(
                f"{h['src']}:{h['sport']} -> {h['dst']}:{h['dport']}"
                for h in sample
            )

            self.security_findings.append(
                {
                    "severity": "HIGH",
                    "type": "Suspicious Payload Signature",
                    "description": (
                        f"{len(hits)} packet(s) matched the signature: "
                        f"'{description}'."
                    ),
                    "evidence": f"Sample flows: {sample_str}",
                }
            )

    def summarize_ja3(self):

        if not self.tls_client_hellos:
            return

        hash_counts = Counter(
            entry["ja3_hash"] for entry in self.tls_client_hellos
        )

        for ja3_hash, count in hash_counts.most_common(10):

            sample = next(
                entry for entry in self.tls_client_hellos
                if entry["ja3_hash"] == ja3_hash
            )

            self.behavioral_findings.append(
                {
                    "severity": "INFO",
                    "type": "TLS ClientHello Fingerprint (JA3)",
                    "description": (
                        f"JA3 fingerprint {ja3_hash} was observed "
                        f"{count} time(s), first from {sample['src']} "
                        f"to {sample['dst']}. This is provided for "
                        f"correlation/pivoting only — cross-reference "
                        f"against a JA3 threat-intel feed (e.g. abuse.ch) "
                        f"to determine if it matches known malware/tooling."
                    ),
                    "evidence": f"JA3 string: {sample['ja3']}",
                }
            )

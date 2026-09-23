"""
Markdown report generation for the PCAP analyzer.

ReportMixin is pure presentation: it reads the final state of a
PCAPAnalyzer (after analyze() has populated everything and detectors
have run) and writes a Markdown file. It contains no detection logic -
if you're adding a new heuristic, you almost certainly want detectors.py
instead, then a couple of lines here to render it if it needs its own
section (most findings just show up automatically in the Behavioral /
Security Findings sections).
"""

import os
import statistics
from collections import Counter
from datetime import datetime

from utils import format_bytes, format_duration, percentage, service_from_port


class ReportMixin:
    """
    Mixed into PCAPAnalyzer alongside PCAPAnalyzerCore and
    DetectionMixin. Relies entirely on attributes set up by
    PCAPAnalyzerCore and the finding lists populated by DetectionMixin.
    """

    def to_findings_summary(self):
        """
        Build a compact, structured (JSON-serializable) summary of this
        capture: metadata, top talkers, and every finding. This is the
        ONLY thing that should ever be sent to an external AI provider
        (see ai_analyst.py) - never raw packets or payload bytes. It is
        deliberately small so a single AI request stays cheap and fast
        even on large captures with hundreds of findings.
        """

        duration = 0

        if self.first_timestamp is not None and self.last_timestamp is not None:
            duration = self.last_timestamp - self.first_timestamp

        top_sources = [
            {"ip": ip, "packets": count, "bytes": self.source_bytes[ip]}
            for ip, count in self.source_packets.most_common(10)
        ]

        top_destinations = [
            {"ip": ip, "packets": count, "bytes": self.destination_bytes[ip]}
            for ip, count in self.destination_packets.most_common(10)
        ]

        top_conversations = [
            {
                "src": src,
                "dst": dst,
                "packets": data["packets"],
                "bytes": data["bytes"],
            }
            for (src, dst), data in sorted(
                self.conversations.items(),
                key=lambda x: x[1]["bytes"],
                reverse=True,
            )[:10]
        ]

        return {
            "capture": {
                "file": os.path.basename(self.pcap_path),
                "total_packets": self.total_packets,
                "total_bytes": self.total_bytes,
                "duration_seconds": round(duration, 2),
                "protocols": dict(self.protocols),
                "unique_source_ips": len(self.source_packets),
                "unique_destination_ips": len(self.destination_packets),
            },
            "top_sources": top_sources,
            "top_destinations": top_destinations,
            "top_conversations": top_conversations,
            "dns": {
                "total_queries": len(self.dns_queries),
                "unique_domains": len(self.dns_domains),
                "qtype_breakdown": dict(self.dns_qtypes),
            },
            "ssh_session_count": len(self.ssh_connections),
            "http_request_count": len(self.http_requests),
            "security_findings": self.security_findings,
            "behavioral_findings": self.behavioral_findings,
        }

    def generate_report(self,figure_paths=None):

        base_name = os.path.splitext(
            os.path.basename(self.pcap_path)
        )[0]

        os.makedirs("reports", exist_ok=True)

        report_path = os.path.join(
            "reports",
            f"{base_name}_report.md"
        )

        duration = 0

        if (
            self.first_timestamp is not None
            and self.last_timestamp is not None
        ):
            duration = (
                self.last_timestamp
                - self.first_timestamp
            )

        report = []

        report.append("# PCAP Network Analysis Report")
        report.append("")
        report.append("## 1. Executive Summary")
        report.append("")

        report.append(f"- **Capture:** `{os.path.basename(self.pcap_path)}`")
        report.append(f"- **Total packets:** {self.total_packets:,}")
        report.append(f"- **Total traffic:** {format_bytes(self.total_bytes)}")
        report.append(f"- **Capture duration:** {format_duration(duration)}")
        report.append(f"- **Unique source IPs:** {len(self.source_packets)}")
        report.append(f"- **Unique destination IPs:** {len(self.destination_packets)}")
        report.append(f"- **Security findings:** {len(self.security_findings)}")
        report.append(f"- **Behavioral findings:** {len(self.behavioral_findings)}")

        high_count = sum(1 for f in self.security_findings if f["severity"] == "HIGH")
        med_count = sum(1 for f in self.security_findings if f["severity"] == "MEDIUM")

        report.append(f"- **High-severity findings:** {high_count}")
        report.append(f"- **Medium-severity findings:** {med_count}")

        report.append("")
        if figure_paths:
            report.append("## Visualizations")
            report.append("")
            for name, path in figure_paths.items():
                if path:
                    report.append(f"### {name.replace('_', ' ').title()}")
                    report.append(f"![{name}]({path})")
                    report.append("")

        report.append("## 2. Capture Metadata")
        report.append("")

        if self.first_timestamp:

            first_date = datetime.fromtimestamp(self.first_timestamp)
            last_date = datetime.fromtimestamp(self.last_timestamp)

            report.append(f"- **Start:** {first_date}")
            report.append(f"- **End:** {last_date}")

        report.append(
            f"- **Average packet size:** "
            f"{statistics.mean(self.packet_sizes):.2f} bytes"
            if self.packet_sizes
            else "- **Average packet size:** N/A"
        )

        report.append("")

        report.append("## 3. Protocol Distribution")
        report.append("")
        report.append("| Protocol | Packets | Percentage |")
        report.append("|---|---:|---:|")

        for protocol, count in self.protocols.most_common():

            report.append(
                f"| {protocol} | {count:,} | "
                f"{percentage(count, self.total_packets):.2f}% |"
            )

        report.append("")

        report.append("## 4. Top Source IPs")
        report.append("")
        report.append("| Source IP | Packets | Bytes |")
        report.append("|---|---:|---:|")

        for ip, count in self.source_packets.most_common(10):
            report.append(f"| {ip} | {count:,} | {format_bytes(self.source_bytes[ip])} |")

        report.append("")

        report.append("## 5. Top Destination IPs")
        report.append("")
        report.append("| Destination IP | Packets | Bytes |")
        report.append("|---|---:|---:|")

        for ip, count in self.destination_packets.most_common(10):
            report.append(f"| {ip} | {count:,} | {format_bytes(self.destination_bytes[ip])} |")

        report.append("")

        report.append("## 6. Top Conversations")
        report.append("")
        report.append("| Source | Destination | Packets | Bytes |")
        report.append("|---|---|---:|---:|")

        conversations = sorted(
            self.conversations.items(),
            key=lambda x: x[1]["bytes"],
            reverse=True
        )

        for (src, dst), data in conversations[:15]:
            report.append(f"| {src} | {dst} | {data['packets']:,} | {format_bytes(data['bytes'])} |")

        report.append("")

        report.append("## 7. Service Detection")
        report.append("")
        report.append("| Destination Port | Service | Packets |")
        report.append("|---:|---|---:|")

        for port, count in self.destination_ports.most_common(20):
            service = service_from_port(port)
            report.append(f"| {port} | {service} | {count:,} |")

        report.append("")

        report.append("## 8. TCP Analysis")
        report.append("")
        report.append(f"- **TCP packets:** {self.protocols['TCP']:,}")
        report.append("")
        report.append("| Flags | Packets |")
        report.append("|---|---:|")

        for flags, count in self.tcp_flags.most_common():
            report.append(f"| `{flags}` | {count:,} |")

        report.append("")
        report.append("### TCP Connections")
        report.append("")
        report.append(
            "| Client | Server | Service | Packets | "
            "Traffic | Duration | Established |"
        )
        report.append("|---|---|---|---:|---:|---:|---|")

        sorted_connections = sorted(
            self.connections.items(),
            key=lambda x: x[1]["bytes"],
            reverse=True
        )

        for key, connection in sorted_connections[:20]:

            client = connection["client"]
            server = connection["server"]

            if not client or not server:
                continue

            duration_conn = (
                connection["last"] - connection["first"]
                if connection["first"] is not None and connection["last"] is not None
                else 0
            )

            report.append(
                f"| {client[0]}:{client[1]} | "
                f"{server[0]}:{server[1]} | "
                f"{service_from_port(server[1])} | "
                f"{connection['packets']:,} | "
                f"{format_bytes(connection['bytes'])} | "
                f"{format_duration(duration_conn)} | "
                f"{'YES' if connection['established'] else 'NO'} |"
            )

        report.append("")

        report.append("## 9. SSH Analysis")
        report.append("")

        if not self.ssh_connections:

            report.append("No SSH session was detected.")

        else:

            report.append(f"Detected **{len(self.ssh_connections)}** SSH session(s).")
            report.append("")
            report.append(
                "| Client | Server | Packets | "
                "Traffic | Client Payload | Server Payload | "
                "Duration | Established |"
            )
            report.append("|---|---|---:|---:|---:|---:|---:|---|")

            for ssh in self.ssh_connections:

                report.append(
                    f"| {ssh['client']}:{ssh['client_port']} | "
                    f"{ssh['server']}:{ssh['server_port']} | "
                    f"{ssh['packets']:,} | "
                    f"{format_bytes(ssh['bytes'])} | "
                    f"{format_bytes(ssh['client_payload'])} | "
                    f"{format_bytes(ssh['server_payload'])} | "
                    f"{format_duration(ssh['duration'])} | "
                    f"{'YES' if ssh['established'] else 'NO'} |"
                )

            report.append("")
            report.append("### SSH Interpretation")
            report.append("")
            report.append(
                "SSH traffic is encrypted by design, so the analyzer "
                "does not attempt to interpret the actual application "
                "content. The analyzer instead evaluates session "
                "metadata, TCP establishment, packet counts, traffic "
                "volume, direction, and repeated-connection patterns "
                "(possible brute force)."
            )
            report.append("")

        report.append("## 10. HTTP Analysis")
        report.append("")

        if not self.http_requests:

            report.append("No plaintext HTTP requests were detected.")

        else:

            report.append(f"Detected **{len(self.http_requests)}** HTTP request(s).")
            report.append("")
            report.append("| Source | Destination | Request | User-Agent |")
            report.append("|---|---|---|---|")

            for request in self.http_requests[:30]:

                ua_display = request.get("user_agent") or "(none)"

                report.append(
                    f"| {request['src']} | "
                    f"{request['dst']} | "
                    f"`{request['line']}` | "
                    f"{ua_display} |"
                )

        report.append("")

        report.append("## 11. DNS Analysis")
        report.append("")
        report.append(f"- **DNS queries:** {len(self.dns_queries):,}")
        report.append(f"- **Unique domains:** {len(self.dns_domains):,}")

        if self.dns_qtypes:
            report.append(f"- **Query type breakdown:** {dict(self.dns_qtypes)}")

        if self.dns_responses_total:
            report.append(
                f"- **DNS responses seen:** {self.dns_responses_total:,} "
                f"(NXDOMAIN: {self.dns_nxdomain_total:,})"
            )

        report.append("")

        if self.dns_domains:

            report.append("| Domain | Queries |")
            report.append("|---|---:|")

            for domain, count in self.dns_domains.most_common(20):
                report.append(f"| `{domain}` | {count:,} |")

        else:

            report.append("No DNS queries were observed.")

        report.append("")

        report.append("## 12. ARP Analysis")
        report.append("")

        total_arp_requests = sum(self.arp_requests.values())
        total_arp_replies = sum(self.arp_replies.values())

        report.append(f"- **ARP requests:** {total_arp_requests:,}")
        report.append(f"- **ARP replies:** {total_arp_replies:,}")
        report.append("")

        report.append("## 13. ICMP Analysis")
        report.append("")

        total_icmp = sum(self.icmp_sources.values())

        report.append(f"- **ICMP packets:** {total_icmp:,}")

        if self.icmp_sources:

            report.append("")
            report.append("| Source | Packets |")
            report.append("|---|---:|")

            for ip, count in self.icmp_sources.most_common(10):
                report.append(f"| {ip} | {count:,} |")

        report.append("")

        report.append("## 14. Packet Size Analysis")
        report.append("")

        if self.packet_sizes:

            report.append(f"- **Minimum:** {min(self.packet_sizes)} bytes")
            report.append(f"- **Maximum:** {max(self.packet_sizes)} bytes")
            report.append(f"- **Average:** {statistics.mean(self.packet_sizes):.2f} bytes")
            report.append(f"- **Median:** {statistics.median(self.packet_sizes):.2f} bytes")

        report.append("")

        report.append("## 15. TLS Fingerprints (JA3, informational)")
        report.append("")

        if not self.tls_client_hellos:

            report.append("No TLS ClientHello messages were parsed.")

        else:

            hash_counts = Counter(e["ja3_hash"] for e in self.tls_client_hellos)

            report.append(f"Parsed **{len(self.tls_client_hellos)}** ClientHello message(s), "
                           f"**{len(hash_counts)}** unique JA3 fingerprint(s).")
            report.append("")
            report.append("| JA3 Hash | Count |")
            report.append("|---|---:|")

            for ja3_hash, count in hash_counts.most_common(10):
                report.append(f"| `{ja3_hash}` | {count:,} |")

            report.append("")
            report.append(
                "> JA3 hashes are provided for correlation only. Cross-check "
                "against a maintained JA3 threat-intel source to identify "
                "known malicious or tooling fingerprints."
            )

        report.append("")

        report.append("## 16. Behavioral Findings")
        report.append("")

        if not self.behavioral_findings:

            report.append("No notable behavioral observations were generated.")

        else:

            for index, finding in enumerate(self.behavioral_findings, start=1):

                report.append(f"### {index}. {finding['type']} [{finding['severity']}]")
                report.append("")
                report.append(f"{finding['description']}")
                report.append("")
                report.append(f"**Evidence:** {finding['evidence']}")
                report.append("")

        report.append("## 17. Security Findings")
        report.append("")

        if not self.security_findings:

            report.append(
                "No suspicious behavior was detected by the "
                "implemented heuristics."
            )
            report.append("")
            report.append(
                "> Absence of detected anomalies does not prove "
                "that the capture is completely benign. The analyzer "
                "uses heuristic detection and should be combined "
                "with manual packet inspection."
            )

        else:

            # Sort HIGH severity first for readability
            severity_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

            sorted_findings = sorted(
                self.security_findings,
                key=lambda f: severity_rank.get(f["severity"], 99)
            )

            for index, finding in enumerate(sorted_findings, start=1):

                report.append(f"### {index}. {finding['type']} [{finding['severity']}]")
                report.append("")
                report.append(f"{finding['description']}")
                report.append("")
                report.append(f"**Evidence:** {finding['evidence']}")
                report.append("")
        if hasattr(self, "carved_files") and self.carved_files:
            report.append("## Extracted Files (File Carving)")
            report.append("")
            report.append("| File Type | Size | Stream | Path |")
            report.append("|---|---|---|---|")
            for f in self.carved_files:
                size_str = f"{f['size']:,} bytes"
                report.append(
            f"| {f['type']} | {size_str} | {f['stream']} | `{f['path']}` |"
        )
        report.append("")
        
        
        if hasattr(self, "vt_results") and self.vt_results:
            report.append("## VirusTotal Analysis")
            report.append("")
            report.append("| File | SHA256 | Detections | Severity | Link |")
            report.append("|---|---|---|---|---|")
            for r in self.vt_results:
                sha_short = r.get("sha256", "")[:16] + "..."
                detections = f"{r.get('detections', 0)}/{r.get('total', 0)}"
                sev = r.get("severity", "INFO")
                url = r.get("vt_url", "")
                link = f"[VT]({url})" if url else "—"
                report.append(
                f"| {r.get('file', '')} | `{sha_short}` "
                f"| {detections} | **{sev}** | {link} |"
        )
        report.append("")
        report.append("## 18. Conclusion")
        report.append("")

        if self.security_findings:

            report.append(
                f"The analyzer identified "
                f"**{len(self.security_findings)} security finding(s)** "
                f"({high_count} high, {med_count} medium) "
                f"requiring further investigation."
            )

        else:

            report.append(
                "No security anomaly matched the implemented "
                "detection thresholds in this capture."
            )

        report.append("")

        report.append(
            "The analysis combines packet-level parsing with "
            "behavioral and statistical heuristics (scan timing, "
            "DNS entropy/churn, connection periodicity, payload "
            "signatures, JA3 fingerprinting). Findings should still "
            "be validated using Wireshark/TShark and the original "
            "PCAP when performing a complete investigation, and "
            "thresholds in the CONFIGURATION section should be tuned "
            "to the network baseline being analyzed."
        )

        report.append("")

        with open(report_path, "w", encoding="utf-8") as file:
            file.write("\n".join(report))

        print(f"[+] Report generated: {report_path}")

        return report_path

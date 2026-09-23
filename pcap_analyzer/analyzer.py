#!/usr/bin/env python3

"""
Sprint 4 - PCAP Analyzer (v2 - hardened detection, split into modules)
Étudiant 2 - Python / Scapy

This is the CLI entry point. The actual logic lives in:
    config.py       - all thresholds, port tables, and signature lists
    utils.py        - stateless helper functions and packet predicates
    core.py         - packet parsing / state building (PCAPAnalyzerCore)
    detectors.py    - detection heuristics (DetectionMixin)
    report.py       - Markdown report generation (ReportMixin)
    visualizer.py   - Matplotlib charts (VisualizerMixin)
    reassembler.py  - TCP stream reassembly + file carving (ReassemblerMixin)
    virustotal.py   - VirusTotal API v3 + local cache (VirusTotalMixin)
    live_capture.py - Real-time sniffing + instant alerts (LiveCapture)
    ai_analyst.py   - Gemini AI executive summary (optional, --ai)

Features:
    - PCAP metadata, protocol distribution, top talkers, conversations
    - TCP connection analysis, service detection, SSH session detection
    - HTTP detection (+ User-Agent / staging-path heuristics)
    - DNS analysis (+ entropy, qtype mix, subdomain churn, NXDOMAIN ratio)
    - ARP analysis (+ spoofing / poisoning heuristic)
    - ICMP analysis
    - TCP SYN scan detection (vertical) + host sweep (horizontal)
    - Stealth scan detection (NULL / FIN / Xmas) + scan speed/timing
    - UDP scan detection (vertical + horizontal)
    - Large transfer / high ICMP / RST-heavy / one-way traffic detection
    - Beaconing / C2-style periodicity detection
    - Payload signature scanning (stagers, shells, encoded PowerShell, PE over HTTP)
    - SMB anomaly detection
    - TLS ClientHello JA3 fingerprinting (informational)
    - TCP stream reassembly + file carving (MZ, PDF, ZIP, JPEG, PNG...)
    - VirusTotal hash lookup + local JSON cache
    - Matplotlib visualizations (protocol dist, top talkers, traffic timeline, alerts)
    - Live capture mode with real-time alerts (--live INTERFACE)
    - Behavioral + security findings, Markdown report generation
    - AI-assisted analysis via Gemini (--ai)

Usage:
    # Post-mortem analysis
    python3 analyzer.py captures/capture.pcap

    # With AI summary
    python3 analyzer.py captures/capture.pcap --ai

    # Live capture mode
    python3 analyzer.py --live eth0
    python3 analyzer.py --live eth0 --filter "tcp port 22 or udp port 53"

Install:
    pip install scapy matplotlib requests python-dotenv
"""

import argparse
import os
import sys

from dotenv import load_dotenv
load_dotenv()

from core import PCAPAnalyzerCore
from detectors import DetectionMixin
from report import ReportMixin
from utils import format_bytes
from visualizer import VisualizerMixin
from reassembler import ReassemblerMixin
from virustotal import VirusTotalMixin
from live_capture import LiveCapture


class PCAPAnalyzer(
    PCAPAnalyzerCore,
    DetectionMixin,
    ReportMixin,
    VisualizerMixin,
    ReassemblerMixin,
    VirusTotalMixin,
):
    """
    The full analyzer: packet parsing (Core) + heuristics (Detection) +
    report writing (Report) + visualizations + TCP reassembly + file carving
    + VirusTotal checks, combined via mixins so each concern can be
    edited/tested independently while behaving as a single object.
    """
    pass


# ------------------------------------------------------------------ #
# Argument parsing                                                     #
# ------------------------------------------------------------------ #

def parse_args():

    parser = argparse.ArgumentParser(
        prog="analyzer.py",
        description=(
            "Analyze a PCAP file for behavioral and security findings, "
            "or run in live capture mode for real-time alerting."
        ),
    )

    # ── Mutually exclusive: pcap file vs live mode ─────────────────
    group = parser.add_mutually_exclusive_group(required=True)

    group.add_argument(
        "pcap_path",
        nargs="?",
        help="Path to the .pcap/.pcapng file to analyze (post-mortem mode).",
    )

    group.add_argument(
        "--live",
        metavar="INTERFACE",
        help=(
            "Live capture mode — sniff on INTERFACE and fire real-time alerts. "
            "Example: --live eth0"
        ),
    )

    # ── Optional flags ─────────────────────────────────────────────
    parser.add_argument(
        "--filter",
        metavar="BPF",
        default=None,
        help=(
            "BPF filter applied to the live capture. "
            "Example: --filter \"tcp port 22 or udp port 53\""
        ),
    )

    parser.add_argument(
        "--ai",
        action="store_true",
        help=(
            "Append an AI-generated executive summary, attack narrative, "
            "and MITRE ATT&CK mapping to the report. Requires the "
            "GEMINI_API_KEY environment variable to be set (free key at "
            "https://aistudio.google.com/apikey). "
            "The AI only ever sees the structured findings, never raw packets. "
            "Ignored in --live mode."
        ),
    )

    parser.add_argument(
        "--no-vt",
        action="store_true",
        help="Skip VirusTotal checks even if VT_API_KEY is set.",
    )

    parser.add_argument(
        "--no-figures",
        action="store_true",
        help="Skip Matplotlib figure generation (faster on headless systems).",
    )

    return parser.parse_args()


# ------------------------------------------------------------------ #
# AI analysis (optional, post-mortem only)                             #
# ------------------------------------------------------------------ #

def run_ai_analysis(analyzer, report_path):
    """
    Best-effort: on any failure (missing key, network, rate limit) this
    prints a clear message and returns without touching the report file,
    so --ai never turns a successful analysis run into a failed one.
    """

    from ai_analyst import generate_ai_summary, AIAnalystError

    print("[+] Requesting AI-assisted analysis (Gemini free tier)...")

    try:
        findings_summary = analyzer.to_findings_summary()
        ai_text = generate_ai_summary(findings_summary)

    except AIAnalystError as error:
        print(f"[!] AI analysis skipped: {error}")
        return

    with open(report_path, "a", encoding="utf-8") as file:
        file.write("\n## 19. AI-Assisted Analysis\n\n")
        file.write(
            "> Generated by an AI model from the structured findings above "
            "(not from raw packets). Verify anything load-bearing before "
            "acting on it.\n\n"
        )
        file.write(ai_text.strip())
        file.write("\n")

    print("[+] AI analysis appended to the report")


# ------------------------------------------------------------------ #
# Live capture mode                                                    #
# ------------------------------------------------------------------ #

def run_live_mode(interface, bpf_filter=None):
    """Start a live capture session. Blocks until Ctrl+C."""
    capture = LiveCapture(interface=interface, bpf_filter=bpf_filter)
    capture.start()


# ------------------------------------------------------------------ #
# Post-mortem analysis mode                                            #
# ------------------------------------------------------------------ #

def run_analysis(pcap_path, use_ai=False, use_vt=True, use_figures=True):
    """Full post-mortem analysis pipeline on a static pcap file."""

    if not os.path.isfile(pcap_path):
        print(f"[!] PCAP file not found: {pcap_path}")
        sys.exit(1)

    try:
        analyzer = PCAPAnalyzer(pcap_path)

        # ── 1. Parse + detect ──────────────────────────────────────
        analyzer.load()
        analyzer.analyze()

        # ── 2. TCP reassembly + file carving ──────────────────────
        print("[*] Reassembling TCP streams and carving files...")
        carved = analyzer.reassemble_streams(output_dir="extracted")

        if carved:
            print(f"[+] {len(carved)} file(s) carved → extracted/")
            for f in carved:
                print(f"    {f['type']} ({f['size']:,} bytes) → {f['path']}")
        else:
            print("[-] No files carved.")

        # ── 3. VirusTotal checks ───────────────────────────────────
        if carved and use_vt:
            vt_api_key = os.getenv("VT_API_KEY")
            if not vt_api_key:
                print(
                    "[!] VT_API_KEY environment variable not set — "
                    "skipping VirusTotal checks.\n"
                    "    Set it with: export VT_API_KEY=your_key_here"
                )
            else:
                analyzer.check_carved_files(api_key=vt_api_key)
        elif not use_vt:
            print("[*] VirusTotal checks skipped (--no-vt).")

        # ── 4. Visualizations ──────────────────────────────────────
        figure_paths = None
        if use_figures:
            print("[*] Generating figures...")
            figure_paths = analyzer.generate_figures()
        else:
            print("[*] Figure generation skipped (--no-figures).")

        # ── 5. Report ──────────────────────────────────────────────
        report_path = analyzer.generate_report(figure_paths)

        # ── 6. AI analysis (optional) ─────────────────────────────
        if use_ai:
            run_ai_analysis(analyzer, report_path)

        # ── 7. Summary ────────────────────────────────────────────
        high_count = sum(
            1 for f in analyzer.security_findings
            if f["severity"] == "HIGH"
        )

        print("")
        print("=" * 60)
        print("ANALYSIS COMPLETE")
        print("=" * 60)
        print(f"Packets analyzed  : {analyzer.total_packets:,}")
        print(f"Traffic           : {format_bytes(analyzer.total_bytes)}")
        print(f"SSH sessions      : {len(analyzer.ssh_connections)}")
        print(f"Behavior findings : {len(analyzer.behavioral_findings)}")
        print(f"Security findings : {len(analyzer.security_findings)} ({high_count} HIGH)")
        print(f"Carved files      : {len(carved)}")
        if hasattr(analyzer, "vt_results"):
            vt_high = sum(1 for r in analyzer.vt_results if r.get("severity") == "HIGH")
            print(f"VT detections     : {len(analyzer.vt_results)} checked, {vt_high} HIGH")
        print(f"Report            : {report_path}")
        print("=" * 60)

    except Exception as error:
        print(f"[!] Analysis failed: {error}")
        import traceback
        traceback.print_exc()
        print("\nMake sure all dependencies are installed:")
        print("    pip install scapy matplotlib requests python-dotenv")
        sys.exit(1)


# ------------------------------------------------------------------ #
# Entry point                                                          #
# ------------------------------------------------------------------ #

def main():

    args = parse_args()

    # ── Live mode ─────────────────────────────────────────────────
    if args.live:
        run_live_mode(interface=args.live, bpf_filter=args.filter)
        return

    # ── Post-mortem mode ──────────────────────────────────────────
    run_analysis(
        pcap_path=args.pcap_path,
        use_ai=args.ai,
        use_vt=not args.no_vt,
        use_figures=not args.no_figures,
    )


if __name__ == "__main__":
    main()
"""
live_capture.py - Sprint 4
Live capture mode : sniff le trafic en temps réel et alerte
instantanément dès qu'un pattern suspect est détecté.
Usage : python3 analyzer.py --live eth0
"""

import time
import threading
from collections import defaultdict
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, ARP


# ------------------------------------------------------------------ #
# Seuils de détection (live — plus agressifs que post-mortem)         #
# ------------------------------------------------------------------ #
SYN_SCAN_THRESHOLD   = 5      # ports différents en fenêtre courte
SYN_SCAN_WINDOW      = 2.0    # secondes
DNS_TXT_THRESHOLD    = 3      # requêtes TXT rapprochées
DNS_TXT_WINDOW       = 5.0    # secondes
SSH_BRUTE_THRESHOLD  = 5      # connexions SSH distinctes
SSH_BRUTE_WINDOW     = 10.0   # secondes


# ------------------------------------------------------------------ #
# Couleurs terminal                                                    #
# ------------------------------------------------------------------ #
class Color:
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    GREEN  = "\033[92m"
    RESET  = "\033[0m"
    BOLD   = "\033[1m"


SEVERITY_COLOR = {
    "HIGH":   Color.RED,
    "MEDIUM": Color.YELLOW,
    "LOW":    Color.BLUE,
    "INFO":   Color.GREEN,
}


def _alert(severity, category, message):
    """Print a formatted real-time alert to the terminal."""
    ts    = datetime.now().strftime("%H:%M:%S")
    color = SEVERITY_COLOR.get(severity, "")
    icon  = {"HIGH": "[!!!]", "MEDIUM": "[!]",
             "LOW": "[~]", "INFO": "[ ]"}.get(severity, "[ ]")
    print(f"{color}{Color.BOLD}{icon} [{ts}] [{severity}] {category}{Color.RESET}"
          f"{color} — {message}{Color.RESET}")


# ------------------------------------------------------------------ #
# LiveCapture engine                                                   #
# ------------------------------------------------------------------ #
class LiveCapture:
    """
    Sniffs packets on a given interface and fires alerts in real time.
    Each detector runs on every incoming packet and maintains its own
    short-term state (time-windowed counters, etc.).
    """

    def __init__(self, interface="eth0", bpf_filter=None):
        self.interface  = interface
        self.bpf_filter = bpf_filter
        self.running    = False

        # Per-detector state
        self._syn_events  = defaultdict(list)   # (src,dst) → [(time, dport)]
        self._dns_txt     = defaultdict(list)   # (src,dst) → [time, ...]
        self._ssh_conns   = defaultdict(list)   # src → [time, ...]
        self._arp_table   = {}                  # ip → mac (ARP spoofing)

        # Stats
        self.packet_count = 0
        self.alert_count  = 0
        self._start_time  = None
        self._lock        = threading.Lock()

    # ------------------------------------------------------------------ #
    # Public API                                                           #
    # ------------------------------------------------------------------ #

    def start(self):
        """Start sniffing. Blocks until Ctrl+C."""
        self.running     = True
        self._start_time = time.time()

        print(f"\n{Color.BOLD}{'='*60}")
        print(f" Live Capture Mode — interface: {self.interface}")
        if self.bpf_filter:
            print(f" BPF filter : {self.bpf_filter}")
        print(f" Press Ctrl+C to stop")
        print(f"{'='*60}{Color.RESET}\n")

        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter,
                prn=self._process_packet,
                store=False,        # don't accumulate packets in memory
                stop_filter=lambda _: not self.running,
            )
        except KeyboardInterrupt:
            pass
        finally:
            self._print_summary()

    def stop(self):
        self.running = False

    # ------------------------------------------------------------------ #
    # Packet dispatcher                                                    #
    # ------------------------------------------------------------------ #

    def _process_packet(self, pkt):
        with self._lock:
            self.packet_count += 1
            now = time.time()

            if pkt.haslayer(IP):
                if pkt.haslayer(TCP):
                    self._detect_syn_scan(pkt, now)
                    self._detect_ssh_brute(pkt, now)
                    self._detect_suspicious_ports(pkt, now)

                if pkt.haslayer(DNS):
                    self._detect_dns_exfiltration(pkt, now)

            if pkt.haslayer(ARP):
                self._detect_arp_spoofing(pkt, now)

    # ------------------------------------------------------------------ #
    # Detectors                                                            #
    # ------------------------------------------------------------------ #

    def _detect_syn_scan(self, pkt, now):
        """Détecte un SYN scan : beaucoup de SYN depuis une source en peu de temps."""
        tcp = pkt[TCP]
        if tcp.flags != "S":    # SYN uniquement
            return

        key = (pkt[IP].src, pkt[IP].dst)
        self._syn_events[key].append((now, tcp.dport))

        # Purge old events outside the window
        self._syn_events[key] = [
            (t, p) for t, p in self._syn_events[key]
            if now - t <= SYN_SCAN_WINDOW
        ]

        ports = {p for _, p in self._syn_events[key]}
        if len(ports) >= SYN_SCAN_THRESHOLD:
            self._fire_alert("HIGH", "PORT SCAN",
                f"{pkt[IP].src} → {pkt[IP].dst} : "
                f"{len(ports)} ports en {SYN_SCAN_WINDOW}s "
                f"(ports: {sorted(ports)[:8]}{'...' if len(ports) > 8 else ''})")
            self._syn_events[key].clear()   # reset après alerte

    def _detect_ssh_brute(self, pkt, now):
        """Détecte un brute-force SSH : trop de connexions SYN vers le port 22."""
        tcp = pkt[TCP]
        if tcp.dport != 22 or tcp.flags != "S":
            return

        src = pkt[IP].src
        self._ssh_conns[src].append(now)

        # Purge old events
        self._ssh_conns[src] = [
            t for t in self._ssh_conns[src]
            if now - t <= SSH_BRUTE_WINDOW
        ]

        count = len(self._ssh_conns[src])
        if count >= SSH_BRUTE_THRESHOLD:
            self._fire_alert("HIGH", "SSH BRUTE FORCE",
                f"{src} → port 22 : {count} tentatives en {SSH_BRUTE_WINDOW}s")
            self._ssh_conns[src].clear()

    def _detect_dns_exfiltration(self, pkt, now):
        """Détecte des rafales de requêtes DNS TXT (tunneling/exfiltration)."""
        dns = pkt[DNS]
        if not pkt.haslayer(DNSQR):
            return
        if dns.qr != 0:         # seulement les requêtes (pas les réponses)
            return
        if pkt[DNSQR].qtype != 16:  # type TXT uniquement
            return

        qname = pkt[DNSQR].qname.decode(errors="ignore")
        key   = (pkt[IP].src, pkt[IP].dst)
        self._dns_txt[key].append((now, qname))

        # Purge old events
        self._dns_txt[key] = [
            (t, n) for t, n in self._dns_txt[key]
            if now - t <= DNS_TXT_WINDOW
        ]

        count    = len(self._dns_txt[key])
        avg_len  = sum(len(n) for _, n in self._dns_txt[key]) / count

        if count >= DNS_TXT_THRESHOLD:
            self._fire_alert("MEDIUM", "DNS EXFILTRATION",
                f"{pkt[IP].src} → {pkt[IP].dst} : "
                f"{count} requêtes TXT en {DNS_TXT_WINDOW}s, "
                f"longueur moyenne des noms = {avg_len:.0f} chars "
                f"(ex: {self._dns_txt[key][-1][1][:40]})")
            self._dns_txt[key].clear()

    def _detect_suspicious_ports(self, pkt, now):
        """Détecte des connexions sur des ports Metasploit/C2 connus."""
        SUSPICIOUS_PORTS = {
            4444:  "Metasploit default",
            1234:  "Common backdoor",
            31337: "Elite backdoor",
            8888:  "Common C2",
            9001:  "Tor relay",
            9050:  "Tor SOCKS proxy",
        }
        tcp = pkt[TCP]
        if tcp.flags != "S":
            return
        for port, label in SUSPICIOUS_PORTS.items():
            if tcp.dport == port or tcp.sport == port:
                self._fire_alert("HIGH", "SUSPICIOUS PORT",
                    f"{pkt[IP].src}:{tcp.sport} → "
                    f"{pkt[IP].dst}:{tcp.dport} "
                    f"({label})")
                break

    def _detect_arp_spoofing(self, pkt, now):
        """Détecte l'ARP spoofing : une IP revendiquée par plusieurs MACs."""
        arp = pkt[ARP]
        if arp.op != 2:     # ARP reply uniquement
            return

        ip  = arp.psrc
        mac = arp.hwsrc

        if ip in self._arp_table:
            if self._arp_table[ip] != mac:
                self._fire_alert("HIGH", "ARP SPOOFING",
                    f"IP {ip} revendiquée par {mac} "
                    f"(précédemment: {self._arp_table[ip]})")
        self._arp_table[ip] = mac

    # ------------------------------------------------------------------ #
    # Alert + summary                                                      #
    # ------------------------------------------------------------------ #

    def _fire_alert(self, severity, category, message):
        self.alert_count += 1
        _alert(severity, category, message)

    def _print_summary(self):
        elapsed = time.time() - self._start_time if self._start_time else 0
        print(f"\n{Color.BOLD}{'='*60}")
        print(f" Capture stopped after {elapsed:.1f}s")
        print(f" Packets processed : {self.packet_count}")
        print(f" Alerts fired      : {self.alert_count}")
        print(f"{'='*60}{Color.RESET}\n")
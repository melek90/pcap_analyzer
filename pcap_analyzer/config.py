"""
Configuration for the PCAP analyzer: detection thresholds, well-known
ports, DNS record types, and payload/user-agent signature lists.

Tune the thresholds in here to match the baseline of the network you're
analyzing - they were chosen to be reasonable defaults, not universal
truths.
"""

SYN_SCAN_PORT_THRESHOLD = 10

SYN_SCAN_PACKET_THRESHOLD = 10

UDP_SCAN_PORT_THRESHOLD = 10

HOST_SWEEP_HOST_THRESHOLD = 10

STEALTH_SCAN_PACKET_THRESHOLD = 3   # even a handful of NULL/FIN/Xmas is abnormal

FAST_SCAN_PPS_THRESHOLD = 20.0      # packets/sec against a single target = aggressive

SLOW_SCAN_MIN_SPAN = 30.0           # seconds; scan spread out = possible evasion

SLOW_SCAN_MIN_PORTS = 15

LARGE_TRANSFER_THRESHOLD = 10 * 1024 * 1024       # 10 MB

ICMP_PACKET_THRESHOLD = 100

RST_PACKET_THRESHOLD = 20

RST_RATIO_THRESHOLD = 0.50

DNS_QUERY_THRESHOLD = 100

DNS_UNIQUE_DOMAIN_THRESHOLD = 50

DNS_LONG_DOMAIN_THRESHOLD = 50

DNS_ENTROPY_THRESHOLD = 3.6         # bits/char on the leftmost label

DNS_ENTROPY_MIN_LABEL_LEN = 12      # ignore short labels, entropy is noisy there

DNS_SUBDOMAIN_CHURN_THRESHOLD = 30  # unique subdomains under one parent domain

DNS_TXT_NULL_RATIO_THRESHOLD = 0.30 # share of TXT/NULL queries out of total

DNS_NXDOMAIN_RATIO_THRESHOLD = 0.30

DNS_HIGH_RATE_QPS_THRESHOLD = 5.0   # sustained queries/sec from one source

ONE_WAY_MIN_PACKETS = 20

BEACON_MIN_PACKETS = 20

BEACON_MIN_DURATION = 60.0          # seconds

BEACON_MAX_CV = 0.35                # coefficient of variation of inter-arrival times

BEACON_MAX_AVG_PAYLOAD = 300        # bytes; small, regular packets

ARP_MAC_FLIP_THRESHOLD = 2          # >1 MAC claiming same IP is suspicious

SMB_PORT = 445

SMB_HIGH_PPS_THRESHOLD = 30.0

COMMON_PORTS = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    135: "MS-RPC",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP-Trap",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP Submission",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    4444: "Metasploit-Default",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
}

DNS_QTYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}

PAYLOAD_SIGNATURES = [
    (b"MZ\x90\x00\x03\x00\x00\x00", "Windows PE executable (MZ header) in payload"),
    (b"powershell -enc", "Encoded PowerShell command"),
    (b"powershell.exe -enc", "Encoded PowerShell command"),
    (b"IEX (New-Object", "PowerShell download-and-execute pattern"),
    (b"/bin/sh -c", "Shell command execution string"),
    (b"/bin/bash -c", "Shell command execution string"),
    (b"cmd.exe /c", "Windows command execution string"),
    (b"eval(base64_decode", "PHP obfuscated eval/base64 payload"),
    (b"core_channel_open", "Metasploit Meterpreter TLV keyword"),
    (b"core_negotiate_tlv", "Metasploit Meterpreter TLV keyword"),
    (b"windows/meterpreter", "Metasploit Meterpreter payload string"),
]

SUSPICIOUS_USER_AGENTS = [
    "msf",
    "meterpreter",
    "sqlmap",
    "nikto",
    "gobuster",
    "dirbuster",
    "hydra",
    "nmap scripting engine",
]

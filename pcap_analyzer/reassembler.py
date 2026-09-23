

import os
from collections import defaultdict
from scapy.all import IP, TCP


# ------------------------------------------------------------------ #
# File signatures (magic bytes)                                        #
# ------------------------------------------------------------------ #

FILE_SIGNATURES = [
    # (magic_bytes, extension, description)
    (b"MZ",             "exe",  "Windows PE Executable"),
    (b"PK\x03\x04",    "zip",  "ZIP / DOCX / XLSX / JAR"),
    (b"%PDF",           "pdf",  "PDF Document"),
    (b"\xff\xd8\xff",  "jpg",  "JPEG Image"),
    (b"\x89PNG\r\n",   "png",  "PNG Image"),
    (b"GIF87a",         "gif",  "GIF Image"),
    (b"GIF89a",         "gif",  "GIF Image"),
    (b"\x1f\x8b",      "gz",   "Gzip Archive"),
    (b"BZh",            "bz2",  "Bzip2 Archive"),
    (b"7z\xbc\xaf",    "7z",   "7-Zip Archive"),
    (b"JFIF",           "jpg",  "JPEG (JFIF)"),
    (b"OggS",           "ogg",  "OGG Media"),
    (b"ftyp",           "mp4",  "MP4 Video"),
    (b"\x00\x00\x01\xba","mpeg","MPEG Video"),
    (b"<!DOCTYPE",      "html", "HTML Document"),
    (b"<html",          "html", "HTML Document"),
    (b"#!/",            "sh",   "Shell Script"),
    (b"#!",             "sh",   "Script"),
]

MAX_STREAM_SIZE = 10 * 1024 * 1024  # 10 MB cap per stream — avoid memory explosion


class TCPStream:
    """
    Buffers and reassembles one direction of a TCP conversation.
    Direction: (src_ip, src_port) → (dst_ip, dst_port).
    """

    def __init__(self):
        self.chunks = {}    # seq_number -> bytes payload
        self.isn = None     # initial sequence number (from SYN or first data packet)
        self.total_bytes = 0

    def add_segment(self, seq, payload):
        if not payload:
            return
        if self.isn is None:
            self.isn = seq
        if self.total_bytes >= MAX_STREAM_SIZE:
            return
        if seq not in self.chunks:
            self.chunks[seq] = payload
            self.total_bytes += len(payload)

    def reassemble(self):
        """
        Returns the ordered byte stream for this direction.
        Handles out-of-order segments and retransmits.
        """
        if not self.chunks:
            return b""

        # Sort chunks by sequence number
        sorted_seqs = sorted(self.chunks.keys())
        result = bytearray()
        expected_seq = sorted_seqs[0]

        for seq in sorted_seqs:
            payload = self.chunks[seq]

            if seq < expected_seq:
                # Retransmit or overlap — skip bytes already written
                overlap = expected_seq - seq
                payload = payload[overlap:]
                if not payload:
                    continue

            if seq > expected_seq:
                # Gap in stream — insert placeholder zeros (missing data)
                gap = seq - expected_seq
                if gap < 65536:  # only fill small gaps
                    result.extend(b"\x00" * gap)
                expected_seq = seq

            result.extend(payload)
            expected_seq = seq + len(payload)

        return bytes(result)


class ReassemblerMixin:
    """
    Mixin for PCAPAnalyzer.
    Requires self.packets (list of Scapy packets from PCAPAnalyzerCore).
    """

    def reassemble_streams(self, output_dir="extracted"):
        """
        Main entry point.
        1. Walk self.packets, buffer each TCP segment per direction.
        2. Reassemble each stream.
        3. Run file carving on reassembled bytes.
        Returns a list of carved file metadata dicts.
        """
        os.makedirs(output_dir, exist_ok=True)

        # streams[(src_ip, src_port, dst_ip, dst_port)] = TCPStream()
        streams = defaultdict(TCPStream)

        for pkt in self.packets:
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                continue
            tcp = pkt[TCP]
            payload = bytes(tcp.payload)
            if not payload:
                continue

            key = (pkt[IP].src, tcp.sport, pkt[IP].dst, tcp.dport)
            streams[key].add_segment(tcp.seq, payload)

        carved_files = []
        stream_summaries = []

        for (src_ip, src_port, dst_ip, dst_port), stream in streams.items():
            data = stream.reassemble()
            if len(data) < 4:
                continue

            summary = {
                "src": f"{src_ip}:{src_port}",
                "dst": f"{dst_ip}:{dst_port}",
                "reassembled_bytes": len(data),
                "carved": []
            }

            # Run file carving on this stream
            carved = self._carve_files(
                data, src_ip, src_port, dst_ip, dst_port, output_dir
            )
            summary["carved"] = carved
            carved_files.extend(carved)
            stream_summaries.append(summary)

        self.stream_summaries = stream_summaries
        self.carved_files = carved_files
        return carved_files

    # ------------------------------------------------------------------ #
    # File carving                                                         #
    # ------------------------------------------------------------------ #

    def _carve_files(self, data, src_ip, src_port, dst_ip, dst_port, output_dir):
        """
        Scans a reassembled byte stream for file magic bytes.
        Writes matched byte ranges to output_dir.
        Returns a list of metadata dicts for each carved file.
        """
        carved = []
        i = 0
        file_index = 0

        while i < len(data):
            matched = False
            for magic, ext, description in FILE_SIGNATURES:
                if data[i:i+len(magic)] == magic:
                    # Try to determine file end (best effort)
                    end = self._find_file_end(data, i, ext)

                    file_bytes = data[i:end]
                    if len(file_bytes) < 8:
                        break

                    # Write to disk
                    fname = (
                        f"{src_ip}_{src_port}-{dst_ip}_{dst_port}"
                        f"_{file_index}.{ext}"
                    ).replace(":", "_")
                    fpath = os.path.join(output_dir, fname)

                    with open(fpath, "wb") as f:
                        f.write(file_bytes)

                    meta = {
                        "type": description,
                        "extension": ext,
                        "size": len(file_bytes),
                        "path": fpath,
                        "stream": f"{src_ip}:{src_port} → {dst_ip}:{dst_port}",
                        "offset": i,
                    }
                    carved.append(meta)
                    file_index += 1

                    i = end
                    matched = True
                    break

            if not matched:
                i += 1

        return carved

    def _find_file_end(self, data, start, ext):
        """
        Best-effort heuristic to find the end of a carved file.
        Returns an offset into data.
        """
        remaining = len(data) - start

        # For known formats, look for a specific end marker or use size caps
        if ext in ("jpg", "jpeg"):
            # JPEG ends with FFD9
            end_marker = data.find(b"\xff\xd9", start + 2)
            if end_marker != -1:
                return end_marker + 2

        if ext == "png":
            # PNG ends with IEND chunk (89 50 4E 47 ... 49 45 4E 44 AE 42 60 82)
            end_marker = data.find(b"IEND\xae\x42\x60\x82", start)
            if end_marker != -1:
                return end_marker + 8

        if ext == "gif":
            # GIF ends with 3B
            end_marker = data.find(b"\x3b", start + 6)
            if end_marker != -1:
                return end_marker + 1

        if ext == "pdf":
            end_marker = data.find(b"%%EOF", start)
            if end_marker != -1:
                return end_marker + 5

        # Default: cap at 5MB or end of data
        return min(start + 5 * 1024 * 1024, len(data))
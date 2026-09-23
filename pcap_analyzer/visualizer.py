import os
import matplotlib
matplotlib.use("Agg")  # mode non-interactif (pas de fenêtre GUI)
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from collections import Counter


SEVERITY_COLOR = {
    "HIGH":   "#e74c3c",
    "MEDIUM": "#f39c12",
    "LOW":    "#3498db",
    "INFO":   "#95a5a6",
}


class VisualizerMixin:
    """
    Mixed into PCAPAnalyzer. Requires PCAPAnalyzerCore state + DetectionMixin findings.
    Call generate_figures() after analyze() to produce all charts.
    """

    def generate_figures(self, output_dir="reports/figures"):

        os.makedirs(output_dir, exist_ok=True)
        paths = {}

        paths["protocol_dist"]  = self._plot_protocol_distribution(output_dir)
        paths["top_talkers"]    = self._plot_top_talkers(output_dir)
        paths["traffic_over_time"] = self._plot_traffic_over_time(output_dir)
        paths["alert_timeline"] = self._plot_alert_timeline(output_dir)

        return paths


    # ------------------------------------------------------------------ #
    # 1. Protocol distribution                                             #
    # ------------------------------------------------------------------ #

    def _plot_protocol_distribution(self, output_dir):

        if not self.protocols:
            return None

        labels = list(self.protocols.keys())
        values = list(self.protocols.values())

        colors = plt.cm.Set2.colors[:len(labels)]

        fig, ax = plt.subplots(figsize=(8, 5))
        bars = ax.barh(labels, values, color=colors)
        ax.bar_label(bars, padding=4, fmt="%d")

        ax.set_xlabel("Packet count")
        ax.set_title("Protocol Distribution")
        ax.invert_yaxis()

        plt.tight_layout()
        path = os.path.join(output_dir, "protocol_distribution.png")
        fig.savefig(path, dpi=150)
        plt.close(fig)

        return path


    # ------------------------------------------------------------------ #
    # 2. Top talkers (source IPs by packet count)                        #
    # ------------------------------------------------------------------ #

    def _plot_top_talkers(self, output_dir):

        if not self.source_packets:
            return None

        top = self.source_packets.most_common(10)
        ips    = [item[0] for item in top]
        counts = [item[1] for item in top]

        fig, ax = plt.subplots(figsize=(8, 5))
        bars = ax.barh(ips, counts, color="#3498db")
        ax.bar_label(bars, padding=4, fmt="%d")

        ax.set_xlabel("Packets sent")
        ax.set_title("Top 10 Source IPs (by packet count)")
        ax.invert_yaxis()

        plt.tight_layout()
        path = os.path.join(output_dir, "top_talkers.png")
        fig.savefig(path, dpi=150)
        plt.close(fig)

        return path


    # ------------------------------------------------------------------ #
    # 3. Traffic over time (packets per interval)                         #
    # ------------------------------------------------------------------ #

    def _plot_traffic_over_time(self, output_dir):

        if not self.packets or self.first_timestamp is None:
            return None

        interval = 1.0  # seconds per bucket
        buckets = Counter()

        for pkt in self.packets:
            try:
                t = float(pkt.time) - self.first_timestamp
                bucket = int(t / interval)
                buckets[bucket] += 1
            except Exception:
                continue

        if not buckets:
            return None

        max_bucket = max(buckets.keys())
        xs = list(range(max_bucket + 1))
        ys = [buckets.get(i, 0) for i in xs]

        fig, ax = plt.subplots(figsize=(10, 4))
        ax.plot(xs, ys, color="#2ecc71", linewidth=1.0)
        ax.fill_between(xs, ys, alpha=0.25, color="#2ecc71")

        ax.set_xlabel("Time (seconds from capture start)")
        ax.set_ylabel("Packets / second")
        ax.set_title("Traffic Volume Over Time")

        plt.tight_layout()
        path = os.path.join(output_dir, "traffic_over_time.png")
        fig.savefig(path, dpi=150)
        plt.close(fig)

        return path


    # ------------------------------------------------------------------ #
    # 4. Alert timeline                                                    #
    # ------------------------------------------------------------------ #

    def _plot_alert_timeline(self, output_dir):

        all_findings = (
            [(f, "security") for f in self.security_findings] +
            [(f, "behavioral") for f in self.behavioral_findings]
        )

        if not all_findings:
            return None

        # Map severity to Y position
        severity_y = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

        xs, ys, colors, labels = [], [], [], []

        for i, (finding, _) in enumerate(all_findings):
            sev = finding.get("severity", "INFO")
            xs.append(i)
            ys.append(severity_y.get(sev, 0))
            colors.append(SEVERITY_COLOR.get(sev, "#95a5a6"))
            labels.append(finding.get("type", ""))

        fig, ax = plt.subplots(figsize=(12, 5))
        ax.scatter(xs, ys, c=colors, s=80, zorder=3)

        ax.set_yticks([0, 1, 2, 3])
        ax.set_yticklabels(["INFO", "LOW", "MEDIUM", "HIGH"])
        ax.set_xlabel("Finding index (order detected)")
        ax.set_title("Alert Timeline by Severity")
        ax.grid(axis="y", linestyle="--", alpha=0.4)

        # Legend
        patches = [
            mpatches.Patch(color=SEVERITY_COLOR[s], label=s)
            for s in ["HIGH", "MEDIUM", "LOW", "INFO"]
        ]
        ax.legend(handles=patches, loc="upper right")

        plt.tight_layout()
        path = os.path.join(output_dir, "alert_timeline.png")
        fig.savefig(path, dpi=150)
        plt.close(fig)

        return path
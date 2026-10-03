"""
Threat Detection & Security Analytics Engine.
Performs real-time rule-based anomaly detection including Port Scanning,
Traffic Flooding/DoS, Suspicious Port Usage, and Malicious TCP Scan Flags.
"""

import time
import logging
from collections import defaultdict, deque
from config import (
    PORT_SCAN_WINDOW_SEC,
    PORT_SCAN_THRESHOLD,
    FLOOD_WINDOW_SEC,
    FLOOD_PACKET_THRESHOLD,
    FLOOD_BYTES_THRESHOLD,
    SUSPICIOUS_PORTS,
    SCAN_TYPES,
)

logger = logging.getLogger(__name__)


class ThreatAnalyzer:
    def __init__(self):
        # Sliding window trackers indexed by Source IP
        # src_ip -> deque([(dst_port, timestamp)])
        self.port_scan_tracker = defaultdict(deque)

        # src_ip -> deque([(length, timestamp)])
        self.flood_tracker = defaultdict(deque)

        # src_ip -> deque([(flags, timestamp)])
        self.syn_tracker = defaultdict(deque)

    def analyze_packet(self, packet_dict):
        """
        Analyzes a single parsed packet dictionary and returns:
        (threat_level, alert_tags_list)
        Threat levels: NONE, LOW, MEDIUM, HIGH, CRITICAL
        """
        src_ip = packet_dict.get("src_ip", "")
        dst_port = packet_dict.get("dst_port")
        src_port = packet_dict.get("src_port")
        protocol = packet_dict.get("protocol", "")
        length = packet_dict.get("length", 0)
        tcp_flags = packet_dict.get("tcp_flags", "") or ""
        timestamp = packet_dict.get("timestamp", time.time())

        alert_tags = []
        severity_rank = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        max_severity = "NONE"

        def raise_threat(level, tag):
            nonlocal max_severity
            alert_tags.append(tag)
            if severity_rank[level] > severity_rank[max_severity]:
                max_severity = level

        # 1. Check Malicious / Evasion TCP Scan Flags
        if protocol == "TCP":
            # TCP Null Scan (No flags)
            if not tcp_flags:
                raise_threat("HIGH", "NULL_SCAN")
            
            # TCP Xmas Scan (FIN, PSH, URG set)
            if "F" in tcp_flags and "P" in tcp_flags and "U" in tcp_flags:
                raise_threat("CRITICAL", "XMAS_SCAN")
            
            # TCP FIN Scan (FIN set without ACK)
            elif tcp_flags == "F":
                raise_threat("MEDIUM", "FIN_SCAN")

        # 2. Check High-Risk / Suspicious Destination & Source Ports
        if dst_port in SUSPICIOUS_PORTS:
            desc = SUSPICIOUS_PORTS[dst_port]
            raise_threat("MEDIUM", f"SUSPICIOUS_DST_PORT_{dst_port}")
        elif src_port in SUSPICIOUS_PORTS:
            raise_threat("LOW", f"SUSPICIOUS_SRC_PORT_{src_port}")

        # 3. Rule-Based Port Scan Anomaly Detection
        if src_ip and dst_port is not None:
            port_queue = self.port_scan_tracker[src_ip]
            port_queue.append((dst_port, timestamp))

            # Prune out-of-window entries
            cutoff = timestamp - PORT_SCAN_WINDOW_SEC
            while port_queue and port_queue[0][1] < cutoff:
                port_queue.popleft()

            # Count unique target ports in window
            unique_ports = {item[0] for item in port_queue}
            if len(unique_ports) >= PORT_SCAN_THRESHOLD:
                if len(unique_ports) >= (PORT_SCAN_THRESHOLD * 2):
                    raise_threat("CRITICAL", f"AGGR_PORT_SCAN ({len(unique_ports)} ports)")
                else:
                    raise_threat("HIGH", f"PORT_SCAN ({len(unique_ports)} ports)")

        # 4. Rule-Based Traffic Flood / DoS Anomaly Detection
        if src_ip:
            flood_queue = self.flood_tracker[src_ip]
            flood_queue.append((length, timestamp))

            cutoff = timestamp - FLOOD_WINDOW_SEC
            while flood_queue and flood_queue[0][1] < cutoff:
                flood_queue.popleft()

            recent_packet_count = len(flood_queue)
            recent_bytes_count = sum(item[0] for item in flood_queue)

            if recent_packet_count >= FLOOD_PACKET_THRESHOLD:
                raise_threat("HIGH", f"PACKET_FLOOD ({recent_packet_count} pkts/5s)")

            if recent_bytes_count >= FLOOD_BYTES_THRESHOLD:
                kb_transferred = round(recent_bytes_count / 1024, 1)
                raise_threat("CRITICAL", f"BANDWIDTH_SPIKE ({kb_transferred} KB/5s)")

        # 5. Large Payload Exfiltration Anomaly
        if length > 1460 and protocol not in ["TCP", "UDP"]:
            raise_threat("LOW", "ANOMALOUS_PAYLOAD_SIZE")

        alert_str = ", ".join(alert_tags) if alert_tags else ""
        return max_severity, alert_str

    def reset(self):
        """Resets all sliding window tracking states."""
        self.port_scan_tracker.clear()
        self.flood_tracker.clear()
        self.syn_tracker.clear()

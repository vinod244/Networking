"""
Packet Sniffing & Traffic Generator Module.
Provides live network interface sniffing using Scapy alongside a realistic
Synthetic Traffic Generator (Demo Mode) for privilege-independent execution.
"""

import sys
import ctypes
import os
import time
import random
import threading
import logging
from database import DatabaseManager
from analyzer import ThreatAnalyzer
from config import PAYLOAD_SNIPPET_LIMIT

logger = logging.getLogger(__name__)

# Try importing Scapy elements safely
HAS_SCAPY = False
try:
    from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, DNS, ARP, Raw, get_if_list, conf
    HAS_SCAPY = True
except Exception as e:
    logger.warning(f"Scapy import warning: {e}. Live capture requires Scapy & WinPcap/Npcap.")


def check_privileges():
    """
    Verifies system privileges required for raw network socket sniffing.
    Returns dict with (is_admin, system_os, message)
    """
    is_admin = False
    system_os = sys.platform

    try:
        if system_os.startswith("win"):
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        else:
            is_admin = os.geteuid() == 0
    except Exception:
        is_admin = False

    if is_admin:
        msg = "Administrator / Root privileges detected. Live network interface capture is fully available."
    else:
        msg = ("Standard user privileges detected. Live capture requires elevated Administrator privileges "
               "or Npcap driver. Synthetic Traffic Generator (Demo Mode) is enabled for testing.")

    return {
        "is_admin": is_admin,
        "system_os": system_os,
        "has_scapy": HAS_SCAPY,
        "message": msg
    }


def get_network_interfaces():
    """Returns list of available network interface names."""
    if HAS_SCAPY:
        try:
            return get_if_list()
        except Exception:
            return ["Default Adapter"]
    return ["Loopback", "Ethernet", "Wi-Fi"]


class NetworkSniffer:
    def __init__(self, interface=None, mode="LIVE"):
        self.interface = interface
        self.mode = mode  # "LIVE" or "SIMULATED"
        self.running = False
        self.thread = None
        self.db_manager = DatabaseManager()
        self.analyzer = ThreatAnalyzer()
        self.packet_count = 0

    def start(self):
        """Starts packet capture in a dedicated background thread."""
        if self.running:
            return
        self.running = True
        if self.mode == "SIMULATED" or not HAS_SCAPY:
            target_func = self._run_simulator
            thread_name = "TrafficSimulatorThread"
        else:
            target_func = self._run_live_sniffer
            thread_name = "LiveSnifferThread"

        self.thread = threading.Thread(target=target_func, daemon=True, name=thread_name)
        self.thread.start()
        logger.info(f"Started packet engine in {self.mode} mode.")

    def stop(self):
        """Stops background packet capture."""
        self.running = False
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2.0)
        logger.info("Stopped packet engine.")

    def _run_live_sniffer(self):
        """Live interface sniffing worker using Scapy."""
        try:
            def packet_callback(pkt):
                if not self.running:
                    return False
                self._process_scapy_packet(pkt)

            # Choose interface or default
            iface = self.interface if (self.interface and self.interface != "Default Adapter") else None
            sniff(
                iface=iface,
                prn=packet_callback,
                store=False,
                stop_filter=lambda x: not self.running
            )
        except Exception as e:
            logger.error(f"Live sniffing error: {e}. Falling back to simulator mode.")
            self.mode = "SIMULATED"
            self._run_simulator()

    def _process_scapy_packet(self, pkt):
        """Parses raw Scapy packet layers into structured packet dictionary."""
        try:
            now = time.time()
            formatted_time = time.strftime("%H:%M:%S", time.localtime(now))
            src_ip, dst_ip = "0.0.0.0", "0.0.0.0"
            src_port, dst_port = None, None
            protocol = "OTHER"
            tcp_flags = ""
            payload_preview = ""
            length = len(pkt)

            # Layer 3 parsing
            if pkt.haslayer(IP):
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
            elif pkt.haslayer(IPv6):
                src_ip = pkt[IPv6].src
                dst_ip = pkt[IPv6].dst
            elif pkt.haslayer(ARP):
                src_ip = pkt[ARP].psrc
                dst_ip = pkt[ARP].pdst
                protocol = "ARP"

            # Layer 4 parsing
            if pkt.haslayer(TCP):
                protocol = "TCP"
                src_port = pkt[TCP].sport
                dst_port = pkt[TCP].dport
                tcp_flags = str(pkt[TCP].flags)
            elif pkt.haslayer(UDP):
                protocol = "UDP"
                src_port = pkt[UDP].sport
                dst_port = pkt[UDP].dport
                if pkt.haslayer(DNS):
                    protocol = "DNS"
            elif pkt.haslayer(ICMP):
                protocol = "ICMP"

            # Payload Preview extraction
            if pkt.haslayer(Raw):
                raw_bytes = pkt[Raw].load[:PAYLOAD_SNIPPET_LIMIT]
                payload_preview = "".join(chr(b) if 32 <= b <= 126 else "." for b in raw_bytes)

            packet_dict = {
                "timestamp": now,
                "formatted_time": formatted_time,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "length": length,
                "tcp_flags": tcp_flags,
                "payload_preview": payload_preview,
            }

            # Analyze for security threats
            threat_level, alert_tags = self.analyzer.analyze_packet(packet_dict)
            packet_dict["threat_level"] = threat_level
            packet_dict["alert_tags"] = alert_tags

            # Save to asynchronous database queue
            self.db_manager.enqueue_packet(packet_dict)
            self.packet_count += 1
        except Exception as e:
            logger.debug(f"Error processing packet: {e}")

    def _run_simulator(self):
        """Synthetic Traffic Generator for Demo Mode and fallback execution."""
        sample_ips = [
            "192.168.1.15", "192.168.1.42", "10.0.0.101", "172.16.0.4",
            "142.250.190.46", "157.240.22.35", "104.16.132.229", "185.220.101.5"
        ]
        attacker_ip = "192.168.1.105"
        suspicious_external_ip = "45.142.214.12"

        sim_tick = 0
        while self.running:
            time.sleep(random.uniform(0.1, 0.4))
            sim_tick += 1
            now = time.time()
            formatted_time = time.strftime("%H:%M:%S", time.localtime(now))

            # Periodic Attack Simulations
            is_port_scan_burst = (sim_tick % 35 == 0)
            is_suspicious_port_probe = (sim_tick % 25 == 0)
            is_xmas_scan = (sim_tick % 60 == 0)
            is_traffic_flood = (sim_tick % 45 == 0)

            if is_port_scan_burst:
                # Generate a rapid sequence of distinct target ports from attacker_ip
                for p in random.sample(range(20, 1024), 12):
                    pkt_dict = {
                        "timestamp": now,
                        "formatted_time": formatted_time,
                        "src_ip": attacker_ip,
                        "dst_ip": "192.168.1.1",
                        "src_port": random.randint(49152, 65535),
                        "dst_port": p,
                        "protocol": "TCP",
                        "length": 64,
                        "tcp_flags": "S",
                        "payload_preview": "SYN Port Probe",
                    }
                    t_lvl, a_tags = self.analyzer.analyze_packet(pkt_dict)
                    pkt_dict["threat_level"] = t_lvl
                    pkt_dict["alert_tags"] = a_tags
                    self.db_manager.enqueue_packet(pkt_dict)
                    self.packet_count += 1

            elif is_suspicious_port_probe:
                target_port = random.choice([23, 445, 3389, 5555])
                pkt_dict = {
                    "timestamp": now,
                    "formatted_time": formatted_time,
                    "src_ip": suspicious_external_ip,
                    "dst_ip": "192.168.1.10",
                    "src_port": random.randint(30000, 50000),
                    "dst_port": target_port,
                    "protocol": "TCP",
                    "length": 128,
                    "tcp_flags": "PA",
                    "payload_preview": r"\x00\x02SMB_Exfiltrate\x90\x90",
                }
                t_lvl, a_tags = self.analyzer.analyze_packet(pkt_dict)
                pkt_dict["threat_level"] = t_lvl
                pkt_dict["alert_tags"] = a_tags
                self.db_manager.enqueue_packet(pkt_dict)
                self.packet_count += 1

            elif is_xmas_scan:
                pkt_dict = {
                    "timestamp": now,
                    "formatted_time": formatted_time,
                    "src_ip": "185.220.101.5",
                    "dst_ip": "192.168.1.1",
                    "src_port": 54321,
                    "dst_port": 80,
                    "protocol": "TCP",
                    "length": 54,
                    "tcp_flags": "FPU",  # FIN, PSH, URG
                    "payload_preview": "XMAS Scan Payload",
                }
                t_lvl, a_tags = self.analyzer.analyze_packet(pkt_dict)
                pkt_dict["threat_level"] = t_lvl
                pkt_dict["alert_tags"] = a_tags
                self.db_manager.enqueue_packet(pkt_dict)
                self.packet_count += 1

            elif is_traffic_flood:
                # Generate high byte volume packets
                for _ in range(15):
                    pkt_dict = {
                        "timestamp": now,
                        "formatted_time": formatted_time,
                        "src_ip": "10.0.0.101",
                        "dst_ip": "192.168.1.1",
                        "src_port": 443,
                        "dst_port": 51234,
                        "protocol": "TCP",
                        "length": 1460,
                        "tcp_flags": "PA",
                        "payload_preview": "High-Volume Video Data Stream...",
                    }
                    t_lvl, a_tags = self.analyzer.analyze_packet(pkt_dict)
                    pkt_dict["threat_level"] = t_lvl
                    pkt_dict["alert_tags"] = a_tags
                    self.db_manager.enqueue_packet(pkt_dict)
                    self.packet_count += 1

            else:
                # Standard Benign Web/DNS Traffic
                proto = random.choice(["TCP", "TCP", "UDP", "DNS", "ICMP"])
                src_ip = random.choice(sample_ips)
                dst_ip = random.choice([ip for ip in sample_ips if ip != src_ip])

                if proto == "TCP":
                    src_port = random.randint(1024, 65535)
                    dst_port = random.choice([80, 443, 8080, 22])
                    flags = random.choice(["PA", "A", "S", "FA"])
                    length = random.randint(64, 1420)
                    preview = "GET /index.html HTTP/1.1\r\nHost: example.com" if dst_port in [80, 8080] else "TLSv1.3 Encrypted Record"
                elif proto == "UDP":
                    src_port = random.randint(1024, 65535)
                    dst_port = random.choice([123, 500, 4500])
                    flags = ""
                    length = random.randint(48, 512)
                    preview = "UDP Datagram Payload"
                elif proto == "DNS":
                    src_port = random.randint(1024, 65535)
                    dst_port = 53
                    flags = ""
                    length = random.randint(60, 180)
                    preview = "Standard Query A api.github.com"
                else:  # ICMP
                    src_port, dst_port = None, None
                    flags = ""
                    length = 64
                    preview = "Echo (ping) request"

                pkt_dict = {
                    "timestamp": now,
                    "formatted_time": formatted_time,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "protocol": proto,
                    "length": length,
                    "tcp_flags": flags,
                    "payload_preview": preview,
                }
                t_lvl, a_tags = self.analyzer.analyze_packet(pkt_dict)
                pkt_dict["threat_level"] = t_lvl
                pkt_dict["alert_tags"] = a_tags
                self.db_manager.enqueue_packet(pkt_dict)
                self.packet_count += 1

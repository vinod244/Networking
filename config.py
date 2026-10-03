"""
Configuration Module for Enterprise Network Traffic Analyzer.
Contains system-wide settings, threat detection thresholds, and database paths.
"""

import os

# Base paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "packets.db")

# Thread Safety & Database Settings
DB_QUEUE_MAXSIZE = 10000
DB_FLUSH_INTERVAL = 1.0  # Seconds between database batch writes

# Sniffer Engine Settings
DEFAULT_PACKET_COUNT = 0  # 0 = infinite continuous capture
PAYLOAD_SNIPPET_LIMIT = 64  # Bytes of payload preview saved

# Threat Detection Rules & Thresholds
PORT_SCAN_WINDOW_SEC = 10.0      # Time window to monitor port scan activity
PORT_SCAN_THRESHOLD = 8          # Distinct destination ports from single IP to trigger alert

FLOOD_WINDOW_SEC = 5.0           # Time window for bandwidth/packet spike detection
FLOOD_PACKET_THRESHOLD = 40      # Packets per window from single IP
FLOOD_BYTES_THRESHOLD = 60000    # Bytes per window from single IP (60 KB)

# Known High-Risk / Suspicious Ports
SUSPICIOUS_PORTS = {
    21: "FTP (Unencrypted File Transfer / Attack Vector)",
    23: "Telnet (Unencrypted Remote Shell)",
    445: "SMB (EternalBlue / Ransomware Vector)",
    1433: "MS-SQL (Database Exposure)",
    3306: "MySQL (Database Exposure)",
    3389: "RDP (Remote Desktop Protocol Exposure)",
    5555: "Android ADB Remote Debugging",
    6667: "IRC (Historical Command & Control Channel)",
}

# TCP Scan Anomaly Flags
SCAN_TYPES = {
    "NULL": "TCP Null Scan (No flags set - reconnaissance)",
    "XMAS": "TCP Xmas Scan (FIN+PSH+URG set - evasion scan)",
    "FIN": "TCP FIN Scan (Only FIN flag set - stealth scan)",
    "SYN_FLOOD": "Potential TCP SYN Flood / Half-Open Attack"
}

# UI Styling Tokens
UI_THEME = {
    "primary_color": "#00F2FE",
    "secondary_color": "#4FACFE",
    "bg_dark": "#0B0F19",
    "card_bg": "#161E2E",
    "border_color": "#232D3F",
    "text_muted": "#8A99AD",
}

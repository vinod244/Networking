"""
Enterprise Network Traffic Analyzer - Streamlit Web Application Dashboard.
Renders live packet feeds, interactive threat analytics, bandwidth charts,
and security anomaly feeds with custom dark cyber styling.
"""

import base64
import os
import sniffer
import time
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# Custom Modules
from config import UI_THEME, SUSPICIOUS_PORTS
from database import DatabaseManager
from sniffer import check_privileges, get_network_interfaces
from service_manager import (
    get_sniffer_status,
    start_background_sniffer,
    stop_background_sniffer,
    restart_background_sniffer
)

# Set Streamlit Page Configuration
st.set_page_config(
    page_title="Enterprise Network Traffic Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


@st.cache_data
def get_base64_image(image_path: str, mtime: float = 0.0) -> str:
    """Read an image file and return its base64-encoded string for CSS embedding."""
    if not os.path.exists(image_path):
        return ""
    with open(image_path, "rb") as f:
        return base64.b64encode(f.read()).decode("utf-8")


_bg_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "background.jpg")
_bg_mtime = os.path.getmtime(_bg_path) if os.path.exists(_bg_path) else 0.0
_bg_b64 = get_base64_image(_bg_path, _bg_mtime)
_bg_style = (
    f'background-image: linear-gradient(rgba(9, 14, 18, 0.62), rgba(9, 13, 11, 0.74)), '
    f'url("data:image/jpeg;base64,{_bg_b64}"); '
    f'background-size: cover; background-position: center; background-attachment: fixed;'
    if _bg_b64
    else "background-color: #090D0B;"
)

# Custom Cyber Dark CSS Styling
CUSTOM_CSS = f"""
<style>
    /* Dark Theme Backgrounds */
    .stApp {{
        {_bg_style}
        color: #E8F5E9;
        font-family: 'Inter', system-ui, -apple-system, sans-serif;
    }}

    [data-testid="stHeader"] {{
        background: transparent;
    }}
    
    /* Sidebar Styling */
    [data-testid="stSidebar"] {{
        background-color: rgba(15, 23, 19, 0.90);
        backdrop-filter: blur(10px);
        border-right: 1px solid #1F352B;
    }}

    /* Metric Cards */
    .metric-card {{
        background: linear-gradient(135deg, rgba(24, 38, 32, 0.88) 0%, rgba(20, 31, 26, 0.92) 100%);
        backdrop-filter: blur(8px);
        border: 1px solid #1F352B;
        border-radius: 10px;
        padding: 18px 20px;
        box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.4), 0 2px 4px -1px rgba(0, 0, 0, 0.3);
    }}
    .metric-value {{
        font-size: 28px;
        font-weight: 700;
        color: #00E676;
        margin-top: 4px;
        letter-spacing: -0.5px;
    }}
    .metric-label {{
        font-size: 13px;
        text-transform: uppercase;
        letter-spacing: 0.8px;
        color: #8FA89B;
        font-weight: 600;
    }}

    /* Table & Dataframe Surface */
    [data-testid="stDataFrame"], [data-testid="stTable"] {{
        background-color: rgba(20, 31, 26, 0.92);
        border: 1px solid #1F352B;
        border-radius: 8px;
    }}

    /* Threat Severity Badges */
    .badge {{
        padding: 4px 10px;
        border-radius: 6px;
        font-weight: 700;
        font-size: 11px;
        letter-spacing: 0.5px;
        display: inline-block;
    }}
    .badge-critical {{ background-color: rgba(255, 59, 92, 0.2); color: #FF3B5C; border: 1px solid #FF3B5C; }}
    .badge-high {{ background-color: rgba(249, 115, 22, 0.2); color: #FDBA74; border: 1px solid #F97316; }}
    .badge-medium {{ background-color: rgba(234, 179, 8, 0.2); color: #FDE047; border: 1px solid #EAB308; }}
    .badge-low {{ background-color: rgba(0, 229, 255, 0.2); color: #00E5FF; border: 1px solid #00E5FF; }}
    .badge-none {{ background-color: rgba(0, 230, 118, 0.2); color: #00E676; border: 1px solid #00E676; }}

    /* Custom Alert Banner */
    .alert-banner {{
        background: linear-gradient(90deg, rgba(255, 59, 92, 0.15) 0%, rgba(20, 31, 26, 0.92) 100%);
        border-left: 4px solid #FF3B5C;
        border-top: 1px solid #1F352B;
        border-right: 1px solid #1F352B;
        border-bottom: 1px solid #1F352B;
        padding: 14px 18px;
        border-radius: 6px;
        margin-bottom: 15px;
    }}
    .alert-title {{
        font-weight: 700;
        color: #FF3B5C;
        font-size: 15px;
    }}

    /* Secondary Info Banner */
    .info-banner {{
        background: linear-gradient(90deg, rgba(0, 229, 255, 0.12) 0%, rgba(20, 31, 26, 0.92) 100%);
        border-left: 4px solid #00E5FF;
        border-top: 1px solid #1F352B;
        border-right: 1px solid #1F352B;
        border-bottom: 1px solid #1F352B;
        padding: 12px 18px;
        border-radius: 6px;
        margin-bottom: 15px;
        color: #E8F5E9;
    }}
    .info-banner-title {{
        font-weight: 700;
        color: #00E5FF;
        font-size: 14px;
    }}
    div[data-testid="stAlert"] {{
        background-color: rgba(20, 31, 26, 0.90);
        border: 1px solid #1F352B;
        color: #E8F5E9;
    }}
    div[data-testid="stAlert"] [data-testid="stMarkdownContainer"] p {{
        color: #E8F5E9;
    }}

    /* Streamlit Tab Styling */
    .stTabs [data-baseweb="tab-list"] {{
        gap: 8px;
        border-bottom: 1px solid #1F352B;
    }}
    .stTabs [data-baseweb="tab"] {{
        padding: 10px 20px;
        border-radius: 6px 6px 0px 0px;
        background-color: rgba(20, 31, 26, 0.88);
        color: #8FA89B;
        font-weight: 600;
        border: 1px solid #1F352B;
        border-bottom: none;
    }}
    .stTabs [aria-selected="true"] {{
        background-color: #00E676 !important;
        color: #090D0B !important;
        border-color: #00E676 !important;
    }}

    /* Top-Right Three-Dot Settings Popover Button */
    [data-testid="stPopover"] button {{
        background-color: rgba(20, 31, 26, 0.92) !important;
        border: 1px solid #1F352B !important;
        color: #E8F5E9 !important;
        border-radius: 8px !important;
        font-size: 18px !important;
        font-weight: 700 !important;
        padding: 4px 12px !important;
    }}
    [data-testid="stPopover"] button:hover {{
        border-color: #00E676 !important;
        color: #00E676 !important;
    }}
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# Initialize Core Services
db_mgr = DatabaseManager()
privilege_info = check_privileges()

# Determine initial preferred mode
preferred_mode = "LIVE" if privilege_info["is_admin"] and privilege_info["has_scapy"] else "SIMULATED"

# Fetch Background Service Status
srv_status = get_sniffer_status()


def reset_total_packets(status: dict, fallback_mode: str) -> None:
    """Clear stored packets and restart the background sniffer counter from zero."""
    was_running = status.get("running", False)
    active_mode = status.get("mode", fallback_mode)
    if active_mode not in ("LIVE", "SIMULATED"):
        active_mode = fallback_mode
    active_iface = status.get("interface", "Default Adapter")

    if was_running:
        stop_background_sniffer()
        time.sleep(0.3)

    db_mgr.clear_database()

    if was_running:
        start_background_sniffer(mode=active_mode, interface=active_iface)
        time.sleep(0.5)

# AUTO-START ON UI OPEN: If background sniffer is not running, launch it automatically
if "auto_started" not in st.session_state:
    st.session_state.auto_started = True
    if not srv_status["running"]:
        start_background_sniffer(mode=preferred_mode)
        time.sleep(0.8)
        srv_status = get_sniffer_status()

st.session_state.engine_running = srv_status["running"]
st.session_state.engine_mode = srv_status.get("mode", preferred_mode)

# Sidebar Configuration Controls
with st.sidebar:
    st.image("https://img.icons8.com/isometric/96/000000/network-cable.png", width=64)
    st.title("Network Analyzer")
    st.caption("Production Traffic Monitoring & Threat Engine")

    st.markdown("---")
    st.subheader("⚡ Capture Controls")

    # Mode Selector
    mode_options = ["LIVE", "SIMULATED"]
    selected_mode = st.radio(
        "Capture Engine Mode",
        options=mode_options,
        index=0 if st.session_state.engine_mode == "LIVE" else 1,
        help="LIVE uses Scapy raw socket capture. SIMULATED provides automated traffic demo mode."
    )

    # Interface Selector
    interfaces = get_network_interfaces()
    selected_iface = st.selectbox("Network Interface", options=interfaces, index=0)

    # Start / Stop Engine Controls
    col_btn1, col_btn2 = st.columns(2)
    with col_btn1:
        if st.button("▶️ Start / Resume", use_container_width=True, disabled=srv_status["running"]):
            start_background_sniffer(mode=selected_mode, interface=selected_iface)
            time.sleep(0.5)
            st.rerun()

    with col_btn2:
        if st.button("⏹️ Stop Service", use_container_width=True, disabled=not srv_status["running"]):
            stop_background_sniffer()
            time.sleep(0.5)
            st.rerun()

    # Status Indicator Badge
    if srv_status["running"]:
        st.success(f"● BACKGROUND DAEMON ACTIVE (PID {srv_status['pid']})")
        st.caption(f"Mode: **{srv_status['mode']}** | Packets: **{srv_status.get('packet_count', 0):,}**")
    else:
        st.warning("○ SERVICE STOPPED")

    with st.expander("ℹ️ Continuous Background Capture"):
        st.markdown(
            "Packet sniffing runs continuously as an independent background service daemon. "
            "**Closing this browser tab will NOT stop packet monitoring.** When you reopen the dashboard, "
            "all traffic captured in the background will be displayed."
        )

    st.markdown("---")
    st.subheader("🔍 Filters & Search")

    # Filters
    selected_protocol = st.selectbox("Protocol Filter", options=["ALL", "TCP", "UDP", "ICMP", "DNS", "ARP", "OTHER"])
    selected_threat = st.selectbox("Threat Level Filter", options=["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"])
    ip_search = st.text_input("IP Search (Src or Dst)", placeholder="e.g. 192.168.1.105")
    keyword_search = st.text_input("Keyword Search", placeholder="e.g. PORT_SCAN or SMB")

    st.markdown("---")
    st.subheader("🔄 Dashboard Refresh")
    auto_refresh = st.checkbox("Auto-Refresh Dashboard", value=True)
    refresh_interval = st.slider("Refresh Interval (sec)", min_value=1, max_value=10, value=2)

# Top Dashboard Header Bar with Three-Dot Settings Menu
col_hdr, col_menu = st.columns([15, 1])
with col_hdr:
    st.markdown("### 🛡️ Enterprise Network Traffic Analyzer")
with col_menu:
    if hasattr(st, "popover"):
        with st.popover("⋮", help="Dashboard Settings & Packet Reset"):
            st.markdown("**Dashboard Settings**")
            st.caption("Restart the packet counter and clear recorded traffic.")
            if st.button("🔄 Restart Total Packets", key="top_menu_reset_packets", type="primary", use_container_width=True):
                reset_total_packets(srv_status, preferred_mode)
                st.session_state.packet_reset_notice = True
                st.rerun()
    else:
        if st.button("⋮", key="top_menu_reset_packets", help="Restart Total Packets"):
            reset_total_packets(srv_status, preferred_mode)
            st.session_state.packet_reset_notice = True
            st.rerun()

if st.session_state.pop("packet_reset_notice", False):
    if hasattr(st, "toast"):
        st.toast("Total packets restarted from 0.", icon="🔄")
    else:
        st.success("Total packets restarted from 0.")

# System Admin Privilege Notification Banner
if not privilege_info["is_admin"]:
    st.markdown(
        f'<div class="info-banner"><span class="info-banner-title">ℹ️ Demo Mode Active:</span> {privilege_info["message"]}</div>',
        unsafe_allow_html=True
    )

# Fetch Summary Statistics from SQLite
stats = db_mgr.get_summary_stats()
mb_transferred = round(stats["total_bytes"] / (1024 * 1024), 2)
kb_transferred = round(stats["total_bytes"] / 1024, 1)
bandwidth_str = f"{mb_transferred} MB" if mb_transferred >= 1.0 else f"{kb_transferred} KB"

# Header Ribbon Metrics
c1, c2, c3, c4, c5 = st.columns(5)
with c1:
    st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Total Packets</div>
            <div class="metric-value">{stats['total_packets']:,}</div>
        </div>
    """, unsafe_allow_html=True)

with c2:
    st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Total Volume</div>
            <div class="metric-value">{bandwidth_str}</div>
        </div>
    """, unsafe_allow_html=True)

with c3:
    st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Unique Hosts</div>
            <div class="metric-value">{stats['unique_src_ips']}</div>
        </div>
    """, unsafe_allow_html=True)

with c4:
    alert_color = "#FF3B5C" if stats['total_alerts'] > 0 else "#00E676"
    st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Threat Alerts</div>
            <div class="metric-value" style="color: {alert_color};">{stats['total_alerts']}</div>
        </div>
    """, unsafe_allow_html=True)

with c5:
    status_str = "DAEMON LIVE" if srv_status["running"] else "SERVICE STOPPED"
    status_col = "#00E676" if srv_status["running"] else "#8FA89B"
    st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Engine Status</div>
            <div class="metric-value" style="color: {status_col}; font-size: 20px;">{status_str}</div>
        </div>
    """, unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

# Main Navigation Tabs
tab_logs, tab_threats, tab_analytics, tab_diagnostics = st.tabs([
    "🛰️ Live Traffic Log",
    "🛡️ Threat Intelligence",
    "📊 Bandwidth & Protocol Analytics",
    "⚙️ System Diagnostics & Export"
])

# ==============================================================================
# TAB 1: LIVE TRAFFIC LOG
# ==============================================================================
with tab_logs:
    st.subheader("Live Packet Stream")
    
    # Query packets with applied filters
    packets = db_mgr.get_packets(
        limit=50,
        src_ip=ip_search if ip_search else "",
        protocol=selected_protocol,
        threat_level=selected_threat,
        search=keyword_search
    )

    if packets:
        df_packets = pd.DataFrame(packets)
        
        # Display formatted stream
        display_df = df_packets[[
            "id", "formatted_time", "src_ip", "src_port", "dst_ip", "dst_port", 
            "protocol", "length", "threat_level", "alert_tags"
        ]].copy()

        # Rename headers for display
        display_df.columns = [
            "ID", "Timestamp", "Source IP", "Src Port", "Destination IP", "Dst Port",
            "Protocol", "Length (B)", "Threat Level", "Alert Tags"
        ]

        st.dataframe(
            display_df,
            use_container_width=True,
            hide_index=True,
            column_config={
                "Length (B)": st.column_config.NumberColumn(format="%d B"),
                "Threat Level": st.column_config.TextColumn()
            }
        )

        st.subheader("Deep Packet Inspector")
        packet_ids = [p["id"] for p in packets]
        selected_pkt_id = st.selectbox("Select Packet ID to Inspect", options=packet_ids)

        if selected_pkt_id:
            pkt_detail = next((p for p in packets if p["id"] == selected_pkt_id), None)
            if pkt_detail:
                col_d1, col_d2 = st.columns(2)
                with col_d1:
                    st.markdown(f"**Packet ID:** `{pkt_detail['id']}`")
                    st.markdown(f"**Timestamp:** `{pkt_detail['formatted_time']}`")
                    st.markdown(f"**Source:** `{pkt_detail['src_ip']}:{pkt_detail['src_port'] or 'N/A'}`")
                    st.markdown(f"**Destination:** `{pkt_detail['dst_ip']}:{pkt_detail['dst_port'] or 'N/A'}`")
                    st.markdown(f"**Protocol:** `{pkt_detail['protocol']}` | **Size:** `{pkt_detail['length']} Bytes`")
                    if pkt_detail['tcp_flags']:
                        st.markdown(f"**TCP Flags:** `{pkt_detail['tcp_flags']}`")

                with col_d2:
                    threat_badge_cls = f"badge-{pkt_detail['threat_level'].lower()}"
                    st.markdown(f"**Threat Assessment:** <span class='badge {threat_badge_cls}'>{pkt_detail['threat_level']}</span>", unsafe_allow_html=True)
                    st.markdown(f"**Alert Tags:** `{pkt_detail['alert_tags'] or 'None'}`")
                    st.markdown("**Payload Preview (ASCII):**")
                    st.code(pkt_detail['payload_preview'] or "[Empty / Encrypted Payload]", language="text")
    else:
        st.info("No packets matched the current filter criteria or database is empty.")

# ==============================================================================
# TAB 2: THREAT INTELLIGENCE & ALERTS
# ==============================================================================
with tab_threats:
    st.subheader("Automated Security Threat Feed")

    alerts = db_mgr.get_alerts(limit=50)

    if alerts:
        col_t1, col_t2 = st.columns([3, 2])

        with col_t1:
            st.markdown("##### 🚨 Active Incident Feed")
            for alert in alerts[:15]:
                t_level = alert["threat_level"]
                badge_cls = f"badge-{t_level.lower()}"
                
                st.markdown(f"""
                    <div class="alert-banner">
                        <div style="display: flex; justify-content: space-between; align-items: center;">
                            <span class="alert-title">[{alert['formatted_time']}] {alert['alert_tags']}</span>
                            <span class="badge {badge_cls}">{t_level}</span>
                        </div>
                        <div style="font-size: 13px; color: #8FA89B; margin-top: 6px;">
                            <b>Origin:</b> {alert['src_ip']} → <b>Target:</b> {alert['dst_ip']}:{alert['dst_port'] or 'N/A'} ({alert['protocol']})
                        </div>
                    </div>
                """, unsafe_allow_html=True)

        with col_t2:
            st.markdown("##### 📈 Severity Breakdown")
            df_alerts = pd.DataFrame(alerts)
            threat_counts = df_alerts["threat_level"].value_counts().reset_index()
            threat_counts.columns = ["Severity", "Count"]

            fig_donut = px.pie(
                threat_counts,
                names="Severity",
                values="Count",
                hole=0.5,
                color="Severity",
                color_discrete_map={
                    "CRITICAL": "#FF3B5C",
                    "HIGH": "#F97316",
                    "MEDIUM": "#EAB308",
                    "LOW": "#00E5FF"
                },
                template="plotly_dark"
            )
            fig_donut.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                margin=dict(l=20, r=20, t=20, b=20)
            )
            st.plotly_chart(fig_donut, use_container_width=True)

        st.markdown("---")
        st.subheader("📚 Incident Response & Threat Dictionary")
        st.markdown("""
        - **PORT_SCAN**: Rapid sequential probes across multiple target ports from a single IP. *Mitigation: Block origin IP on firewall / rate limit ICMP & TCP SYN.*
        - **BANDWIDTH_SPIKE / PACKET_FLOOD**: Potential Denial of Service (DoS) or data exfiltration burst. *Mitigation: Inspect payload bytes, apply QoS bandwidth throttling.*
        - **XMAS_SCAN / NULL_SCAN**: Evasion scanning techniques attempting to bypass stateless firewalls by using abnormal TCP flag combinations.
        - **SUSPICIOUS_DST_PORT**: Network traffic directed at known legacy or unencrypted services (e.g., Telnet port 23, SMB port 445, ADB port 5555).
        """)
    else:
        st.success("✅ Clean Network Status: No security threats or anomalies detected in current dataset.")

# ==============================================================================
# TAB 3: BANDWIDTH & PROTOCOL ANALYTICS
# ==============================================================================
with tab_analytics:
    st.subheader("Bandwidth & Protocol Performance Metrics")

    col_a1, col_a2 = st.columns(2)

    with col_a1:
        st.markdown("##### 📉 Bandwidth Usage Over Time (Bytes/sec)")
        df_bw = db_mgr.get_bandwidth_time_series(interval_sec=3)
        if not df_bw.empty:
            fig_bw = px.line(
                df_bw,
                x="formatted_bucket",
                y="bytes_transferred",
                labels={"formatted_bucket": "Time", "bytes_transferred": "Bytes Transferred"},
                template="plotly_dark",
                line_shape="spline"
            )
            fig_bw.update_traces(line_color="#00E676", line_width=3)
            fig_bw.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(showgrid=False),
                yaxis=dict(showgrid=True, gridcolor="#1F352B")
            )
            st.plotly_chart(fig_bw, use_container_width=True)
        else:
            st.info("Insufficient data for time series graph.")

    with col_a2:
        st.markdown("##### 🍰 Protocol Distribution")
        df_proto = db_mgr.get_protocol_distribution()
        if not df_proto.empty:
            fig_proto = px.pie(
                df_proto,
                names="protocol",
                values="count",
                hole=0.4,
                template="plotly_dark",
                color_discrete_sequence=px.colors.qualitative.Pastel
            )
            fig_proto.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)"
            )
            st.plotly_chart(fig_proto, use_container_width=True)
        else:
            st.info("No protocol data recorded.")

    col_a3, col_a4 = st.columns(2)

    with col_a3:
        st.markdown("##### 🏆 Top Talkers (Source IPs by Volume)")
        df_talkers = db_mgr.get_top_talkers(limit=8)
        if not df_talkers.empty:
            fig_talkers = px.bar(
                df_talkers,
                x="total_bytes",
                y="src_ip",
                orientation="h",
                labels={"total_bytes": "Total Bytes", "src_ip": "Source IP"},
                template="plotly_dark",
                color="total_bytes",
                color_continuous_scale=["#141F1A", "#00E676"]
            )
            fig_talkers.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                yaxis=dict(autorange="reversed")
            )
            st.plotly_chart(fig_talkers, use_container_width=True)

    with col_a4:
        st.markdown("##### 🎯 Target Port Frequency")
        df_ports = db_mgr.get_top_ports(limit=8)
        if not df_ports.empty:
            df_ports["dst_port_str"] = df_ports["dst_port"].astype(str)
            fig_ports = px.bar(
                df_ports,
                x="dst_port_str",
                y="frequency",
                labels={"dst_port_str": "Port Number", "frequency": "Hit Count"},
                template="plotly_dark",
                color_discrete_sequence=["#00E676"]
            )
            fig_ports.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)"
            )
            st.plotly_chart(fig_ports, use_container_width=True)

# ==============================================================================
# TAB 4: SYSTEM DIAGNOSTICS & EXPORT
# ==============================================================================
with tab_diagnostics:
    st.subheader("System Environment & Database Management")

    col_s1, col_s2 = st.columns(2)

    with col_s1:
        st.markdown("##### 🖥️ System Privileges & Platform Status")
        st.markdown(f"**Operating System:** `{privilege_info['system_os']}`")
        st.markdown(f"**Admin / Root Privileges:** `{privilege_info['is_admin']}`")
        st.markdown(f"**Scapy Library Available:** `{privilege_info['has_scapy']}`")
        st.markdown(f"**Active Mode:** `{srv_status.get('mode', 'N/A')}`")
        st.info(privilege_info["message"])

    with col_s2:
        st.markdown("##### 💾 Database Controls & Export")
        st.markdown(f"**Database Path:** `{db_mgr.db_path}`")
        st.markdown(f"**Total Records:** `{stats['total_packets']:,}`")

        # Export Actions
        df_export = db_mgr.export_to_dataframe(limit=5000)
        
        col_ex1, col_ex2 = st.columns(2)
        with col_ex1:
            csv_bytes = df_export.to_csv(index=False).encode('utf-8')
            st.download_button(
                label="📥 Download CSV",
                data=csv_bytes,
                file_name="network_traffic_export.csv",
                mime="text/csv",
                use_container_width=True
            )

        with col_ex2:
            json_bytes = df_export.to_json(orient="records", indent=2).encode('utf-8')
            st.download_button(
                label="📥 Download JSON",
                data=json_bytes,
                file_name="network_traffic_export.json",
                mime="application/json",
                use_container_width=True
            )

        st.markdown("---")
        if st.button("🗑️ Clear All Packet Records", type="secondary", use_container_width=True):
            reset_total_packets(srv_status, preferred_mode)
            st.session_state.packet_reset_notice = True
            st.rerun()

# Auto-Refresh Loop
if auto_refresh and srv_status["running"]:
    time.sleep(refresh_interval)
    st.rerun()

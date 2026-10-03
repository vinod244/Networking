"""
Enterprise Network Traffic Analyzer - Streamlit Web Application Dashboard.
Renders live packet feeds, interactive threat analytics, bandwidth charts,
and security anomaly feeds with custom dark cyber styling.
"""

import time
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

# Custom Modules
from config import UI_THEME, SUSPICIOUS_PORTS
from database import DatabaseManager
from sniffer import NetworkSniffer, check_privileges, get_network_interfaces

# Set Streamlit Page Configuration
st.set_page_config(
    page_title="Enterprise Network Traffic Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom Cyber Dark CSS Styling
CUSTOM_CSS = """
<style>
    /* Dark Theme Backgrounds */
    .stApp {
        background-color: #0B0F19;
        color: #E2E8F0;
        font-family: 'Inter', system-ui, -apple-system, sans-serif;
    }
    
    /* Sidebar Styling */
    [data-testid="stSidebar"] {
        background-color: #111827;
        border-right: 1px solid #1F2937;
    }

    /* Metric Cards */
    .metric-card {
        background: linear-gradient(135deg, #1E293B 0%, #0F172A 100%);
        border: 1px solid #334155;
        border-radius: 10px;
        padding: 18px 20px;
        box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.3), 0 2px 4px -1px rgba(0, 0, 0, 0.2);
    }
    .metric-value {
        font-size: 28px;
        font-weight: 700;
        color: #38BDF8;
        margin-top: 4px;
        letter-spacing: -0.5px;
    }
    .metric-label {
        font-size: 13px;
        text-transform: uppercase;
        letter-spacing: 0.8px;
        color: #94A3B8;
        font-weight: 600;
    }

    /* Threat Severity Badges */
    .badge {
        padding: 4px 10px;
        border-radius: 6px;
        font-weight: 700;
        font-size: 11px;
        letter-spacing: 0.5px;
        display: inline-block;
    }
    .badge-critical { background-color: #7F1D1D; color: #FCA5A5; border: 1px solid #EF4444; }
    .badge-high { background-color: #7C2D12; color: #FDBA74; border: 1px solid #F97316; }
    .badge-medium { background-color: #713F12; color: #FDE047; border: 1px solid #EAB308; }
    .badge-low { background-color: #1E3A8A; color: #93C5FD; border: 1px solid #3B82F6; }
    .badge-none { background-color: #064E3B; color: #6EE7B7; border: 1px solid #10B981; }

    /* Custom Alert Banner */
    .alert-banner {
        background: linear-gradient(90deg, #450A0A 0%, #1E293B 100%);
        border-left: 4px solid #EF4444;
        padding: 14px 18px;
        border-radius: 6px;
        margin-bottom: 15px;
    }
    .alert-title {
        font-weight: 700;
        color: #F87171;
        font-size: 15px;
    }

    /* Streamlit Tab Styling */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
        border-bottom: 1px solid #1E293B;
    }
    .stTabs [data-baseweb="tab"] {
        padding: 10px 20px;
        border-radius: 6px 6px 0px 0px;
        background-color: #1E293B;
        color: #94A3B8;
        font-weight: 600;
    }
    .stTabs [aria-selected="true"] {
        background-color: #0EA5E9 !important;
        color: #FFFFFF !important;
    }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# Initialize Core Services
db_mgr = DatabaseManager()
privilege_info = check_privileges()

# Initialize Streamlit Session States
if "sniffer" not in st.session_state:
    # Default to SIMULATED mode if scapy/privileges missing, else LIVE
    initial_mode = "LIVE" if privilege_info["is_admin"] and privilege_info["has_scapy"] else "SIMULATED"
    st.session_state.sniffer = NetworkSniffer(mode=initial_mode)
    st.session_state.engine_running = False
    st.session_state.engine_mode = initial_mode

sniffer = st.session_state.sniffer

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
        if st.button("▶️ Start", use_container_width=True, disabled=st.session_state.engine_running):
            sniffer.mode = selected_mode
            sniffer.interface = selected_iface
            sniffer.start()
            st.session_state.engine_running = True
            st.rerun()

    with col_btn2:
        if st.button("⏹️ Stop", use_container_width=True, disabled=not st.session_state.engine_running):
            sniffer.stop()
            st.session_state.engine_running = False
            st.rerun()

    # Status Indicator Badge
    if st.session_state.engine_running:
        st.success(f"● ENGINE RUNNING ({selected_mode} MODE)")
    else:
        st.warning("○ ENGINE STOPPED")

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

# System Admin Privilege Notification Banner
if not privilege_info["is_admin"]:
    st.info(f"ℹ️ **Demo Mode Active:** {privilege_info['message']}")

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
    alert_color = "#F87171" if stats['total_alerts'] > 0 else "#34D399"
    st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Threat Alerts</div>
            <div class="metric-value" style="color: {alert_color};">{stats['total_alerts']}</div>
        </div>
    """, unsafe_allow_html=True)

with c5:
    status_str = "ACTIVE" if st.session_state.engine_running else "IDLE"
    status_col = "#38BDF8" if st.session_state.engine_running else "#94A3B8"
    st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Engine Status</div>
            <div class="metric-value" style="color: {status_col};">{status_str}</div>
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
                        <div style="font-size: 13px; color: #CBD5E1; margin-top: 6px;">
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
                    "CRITICAL": "#EF4444",
                    "HIGH": "#F97316",
                    "MEDIUM": "#EAB308",
                    "LOW": "#3B82F6"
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
            fig_bw.update_traces(line_color="#0EA5E9", line_width=3)
            fig_bw.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(showgrid=False),
                yaxis=dict(showgrid=True, gridcolor="#1E293B")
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
                color_continuous_scale="Blues"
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
                color_discrete_sequence=["#38BDF8"]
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
        st.markdown(f"**Active Mode:** `{sniffer.mode}`")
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
            db_mgr.clear_database()
            st.success("Database cleared successfully.")
            st.rerun()

# Auto-Refresh Loop
if auto_refresh and st.session_state.engine_running:
    time.sleep(refresh_interval)
    st.rerun()

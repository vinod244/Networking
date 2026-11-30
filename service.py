"""
Standalone Service Daemon Runner for Enterprise Network Traffic Analyzer.
Can be executed as a background process or managed via CLI.

Usage:
  python service.py run [--mode LIVE|SIMULATED] [--iface INTERFACE]
  python service.py start [--mode LIVE|SIMULATED] [--iface INTERFACE]
  python service.py stop
  python service.py status
"""

import os
import sys
import time
import json
import signal
import argparse
import logging
from config import BASE_DIR
from sniffer import NetworkSniffer, check_privileges
from service_manager import (
    PID_FILE,
    STATUS_FILE,
    get_sniffer_status,
    start_background_sniffer,
    stop_background_sniffer,
    cleanup_pid_file
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("SnifferService")


def run_daemon(mode="LIVE", interface=None):
    """Main daemon loop running NetworkSniffer continuously in background."""
    pid = os.getpid()

    # Verify admin privileges for LIVE mode fallback
    priv_info = check_privileges()
    if mode == "LIVE" and not (priv_info["is_admin"] and priv_info["has_scapy"]):
        logger.warning("Admin/Scapy unavailable for LIVE mode. Falling back to SIMULATED mode.")
        mode = "SIMULATED"

    logger.info(f"Starting Sniffer Service Daemon [PID {pid}] in {mode} mode...")

    # Write PID File
    try:
        with open(PID_FILE, "w") as f:
            f.write(str(pid))
    except Exception as e:
        logger.error(f"Failed to write PID file: {e}")

    sniffer = NetworkSniffer(interface=interface, mode=mode)
    start_time = time.time()
    is_running = True

    def signal_handler(signum, frame):
        nonlocal is_running
        logger.info("Termination signal received. Shutting down daemon gracefully...")
        is_running = False

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    try:
        sniffer.start()
        logger.info(f"Sniffer Engine started. Continuous capturing active on interface '{interface or 'Default'}'.")

        while is_running and sniffer.running:
            # Write heartbeat status file
            status_data = {
                "running": True,
                "pid": pid,
                "mode": sniffer.mode,
                "interface": interface or "Default Adapter",
                "started_at": start_time,
                "packet_count": sniffer.packet_count,
                "last_heartbeat": time.time()
            }
            try:
                with open(STATUS_FILE, "w") as f:
                    json.dump(status_data, f)
            except Exception:
                pass

            time.sleep(1.0)
    except Exception as e:
        logger.error(f"Daemon runtime error: {e}")
    finally:
        logger.info("Stopping Sniffer Engine and cleaning up PID files...")
        sniffer.stop()
        cleanup_pid_file()
        logger.info("Daemon shutdown complete.")


if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
if sys.stderr and hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def main():
    parser = argparse.ArgumentParser(description="Network Sniffer Background Service Controller")
    parser.add_argument("command", choices=["run", "start", "stop", "status", "restart"], help="Action to perform")
    parser.add_argument("--mode", choices=["LIVE", "SIMULATED"], default="LIVE", help="Sniffer execution mode")
    parser.add_argument("--iface", type=str, default=None, help="Network interface name")

    args = parser.parse_args()

    if args.command == "run":
        run_daemon(mode=args.mode, interface=args.iface)

    elif args.command == "start":
        if get_sniffer_status()["running"]:
            print(f"[+] Sniffer daemon is already running (PID: {get_sniffer_status()['pid']}).")
        else:
            print(f"[*] Launching Sniffer daemon in {args.mode} mode...")
            if start_background_sniffer(mode=args.mode, interface=args.iface):
                print("[+] Service launched successfully!")
            else:
                print("[-] Failed to launch service daemon.")

    elif args.command == "stop":
        status = get_sniffer_status()
        if not status["running"]:
            print("[i] Sniffer daemon is not currently running.")
        else:
            print(f"[*] Stopping Sniffer daemon (PID {status['pid']})...")
            if stop_background_sniffer():
                print("[+] Sniffer daemon stopped successfully.")
            else:
                print("[-] Failed to stop service daemon.")

    elif args.command == "restart":
        print("[*] Restarting Sniffer daemon...")
        stop_background_sniffer()
        time.sleep(0.5)
        if start_background_sniffer(mode=args.mode, interface=args.iface):
            print("[+] Service restarted successfully!")
        else:
            print("[-] Failed to restart service daemon.")

    elif args.command == "status":
        status = get_sniffer_status()
        if status["running"]:
            uptime_min = round(status["uptime_sec"] / 60, 1)
            print("==================================================")
            print("  NETWORK SNIFFER SERVICE STATUS: ACTIVE")
            print(f"  * PID:          {status['pid']}")
            print(f"  * Mode:         {status['mode']}")
            print(f"  * Interface:    {status['interface']}")
            print(f"  * Packets:      {status['packet_count']:,}")
            print(f"  * Uptime:       {uptime_min} mins")
            print("==================================================")
        else:
            print("==================================================")
            print("  NETWORK SNIFFER SERVICE STATUS: INACTIVE")
            print("==================================================")


if __name__ == "__main__":
    main()

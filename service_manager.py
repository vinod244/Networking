"""
Background Service Manager for Enterprise Network Traffic Analyzer.
Provides process control, health checks, PID tracking, and background daemon execution
to ensure packet capture continues running seamlessly even when the UI browser tab is closed.
"""

import os
import sys
import time
import json
import signal
import subprocess
import logging
from config import BASE_DIR

logger = logging.getLogger(__name__)

PID_FILE = os.path.join(BASE_DIR, "sniffer.pid")
STATUS_FILE = os.path.join(BASE_DIR, "sniffer_status.json")


def is_process_alive(pid: int) -> bool:
    """Checks if a process with the given PID is currently active."""
    if pid <= 0:
        return False
    try:
        if sys.platform.startswith("win"):
            import ctypes
            kernel32 = ctypes.windll.kernel32
            SYNCHRONIZE = 0x00100000
            process = kernel32.OpenProcess(SYNCHRONIZE, False, pid)
            if process:
                kernel32.CloseHandle(process)
                return True
            return False
        else:
            os.kill(pid, 0)
            return True
    except Exception:
        return False


def get_sniffer_status() -> dict:
    """
    Reads background daemon status from PID and status JSON file.
    Returns status dict with running boolean, pid, mode, uptime, and packet stats.
    """
    default_status = {
        "running": False,
        "pid": None,
        "mode": "UNKNOWN",
        "interface": "Default",
        "started_at": None,
        "uptime_sec": 0,
        "packet_count": 0,
        "last_heartbeat": 0
    }

    if not os.path.exists(PID_FILE):
        return default_status

    try:
        with open(PID_FILE, "r") as f:
            pid = int(f.read().strip())
    except Exception:
        return default_status

    if not is_process_alive(pid):
        # Clean up stale PID file if process died
        cleanup_pid_file()
        return default_status

    default_status["running"] = True
    default_status["pid"] = pid

    if os.path.exists(STATUS_FILE):
        try:
            with open(STATUS_FILE, "r") as f:
                data = json.load(f)
                default_status.update(data)
                default_status["running"] = True
                if data.get("started_at"):
                    default_status["uptime_sec"] = int(time.time() - data["started_at"])
        except Exception as e:
            logger.debug(f"Error reading status file: {e}")

    return default_status


def is_sniffer_running() -> bool:
    """Returns True if the background sniffer service process is currently active."""
    status = get_sniffer_status()
    return status["running"]


def start_background_sniffer(mode: str = "LIVE", interface: str = None) -> bool:
    """
    Launches the sniffer service as a background daemon process.
    Returns True if successfully launched or already running.
    """
    status = get_sniffer_status()
    if status["running"]:
        logger.info(f"Background sniffer already running with PID {status['pid']}.")
        return True

    service_script = os.path.join(BASE_DIR, "service.py")
    cmd = [sys.executable, service_script, "run", "--mode", mode]
    if interface and interface != "Default Adapter":
        cmd.extend(["--iface", interface])

    try:
        if sys.platform.startswith("win"):
            creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
            proc = subprocess.Popen(
                cmd,
                creationflags=creationflags,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
        else:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                preexec_fn=os.setpgrp
            )

        # Write PID immediately so status checks find it right away
        try:
            with open(PID_FILE, "w") as f:
                f.write(str(proc.pid))
        except Exception:
            pass

        logger.info(f"Launched background sniffer process with PID {proc.pid}.")

        # Poll for up to 3 seconds to verify process is alive
        for _ in range(6):
            time.sleep(0.5)
            if is_process_alive(proc.pid):
                return True

        return is_sniffer_running()
    except Exception as e:
        logger.error(f"Failed to launch background sniffer service: {e}")
        return False


def stop_background_sniffer() -> bool:
    """Terminates the running background sniffer daemon process."""
    if not os.path.exists(PID_FILE):
        return True

    try:
        with open(PID_FILE, "r") as f:
            pid = int(f.read().strip())

        if is_process_alive(pid):
            if sys.platform.startswith("win"):
                subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
            else:
                os.kill(pid, signal.SIGTERM)
                time.sleep(0.5)
                if is_process_alive(pid):
                    os.kill(pid, signal.SIGKILL)

        cleanup_pid_file()
        logger.info(f"Stopped background sniffer process {pid}.")
        return True
    except Exception as e:
        logger.error(f"Error stopping background sniffer process: {e}")
        cleanup_pid_file()
        return False


def restart_background_sniffer(mode: str = "LIVE", interface: str = None) -> bool:
    """Restarts the background sniffer process."""
    stop_background_sniffer()
    time.sleep(0.5)
    return start_background_sniffer(mode=mode, interface=interface)


def cleanup_pid_file():
    """Removes stale PID and status files."""
    for filepath in [PID_FILE, STATUS_FILE]:
        if os.path.exists(filepath):
            try:
                os.remove(filepath)
            except Exception:
                pass

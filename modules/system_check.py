"""System verification module for Crackify.
Handles privilege checks, dependency verification, and system diagnostic routines.
Developed By: Abdul Basit
"""

import logging
import os
import platform
import shutil
import subprocess
import sys
from typing import Dict, List, Tuple

logger = logging.getLogger("crackify.system_check")

# List of required external binary dependencies for wireless auditing
REQUIRED_TOOLS = ["aircrack-ng", "airmon-ng", "airodump-ng", "iw", "ip"]

# Optional helper tools that provide enriched hardware metadata
OPTIONAL_TOOLS = ["lspci", "lsusb", "rfkill", "ethtool"]

# Common processes that can interfere with wireless monitor mode
INTERFERING_PROCESSES = ["NetworkManager", "wpa_supplicant", "dhclient"]


def is_root() -> bool:
    """Check if the current process has administrative / root privileges.

    Returns:
        bool: True if running as root or administrative user, False otherwise.
    """
    try:
        if hasattr(os, "geteuid"):
            return os.geteuid() == 0
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception as exc:
        logger.debug("Failed privilege check with exception: %s", exc)
        return False


def get_system_environment() -> Dict[str, str]:
    """Retrieve details about the host operating system and Python runtime.

    Returns:
        dict: System metadata including OS, architecture, kernel, and python version.
    """
    return {
        "os": platform.system(),
        "platform": platform.platform(),
        "release": platform.release(),
        "architecture": platform.machine(),
        "python_version": sys.version.split()[0],
        "is_linux": platform.system().lower() == "linux",
    }


def check_tool_installed(tool_name: str) -> Tuple[bool, str]:
    """Check if a specific command-line binary is installed in PATH.

    Args:
        tool_name: The executable binary name (e.g. 'aircrack-ng').

    Returns:
        tuple: (installed: bool, path: str)
    """
    path = shutil.which(tool_name)
    if path:
        return True, path
    return False, ""


def check_dependencies() -> Dict[str, Dict[str, any]]:
    """Verify presence of all required and optional external tools.

    Returns:
        dict: Detailed breakdown of tool availability, missing required tools, and status.
    """
    results = {
        "required": {},
        "optional": {},
        "all_required_present": True,
        "missing_required": [],
        "missing_optional": [],
    }

    for tool in REQUIRED_TOOLS:
        installed, path = check_tool_installed(tool)
        results["required"][tool] = {"installed": installed, "path": path}
        if not installed:
            results["all_required_present"] = False
            results["missing_required"].append(tool)

    for tool in OPTIONAL_TOOLS:
        installed, path = check_tool_installed(tool)
        results["optional"][tool] = {"installed": installed, "path": path}
        if not installed:
            results["missing_optional"].append(tool)

    return results


def check_rfkill_blocks() -> List[str]:
    """Check if wireless hardware is soft or hard blocked via rfkill.

    Returns:
        list of strings describing any active rfkill blocks.
    """
    blocked = []
    if not shutil.which("rfkill"):
        return blocked

    try:
        proc = subprocess.run(
            ["rfkill", "list", "wifi"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if proc.returncode == 0:
            lines = proc.stdout.splitlines()
            for line in lines:
                if "Soft blocked: yes" in line:
                    blocked.append("Wireless interface is SOFT BLOCKED (run: rfkill unblock wifi)")
                elif "Hard blocked: yes" in line:
                    blocked.append("Wireless interface is HARD BLOCKED (check physical hardware switch/Fn key)")
    except Exception as exc:
        logger.debug("Failed to check rfkill status: %s", exc)

    return blocked


def kill_interfering_processes() -> Tuple[bool, str]:
    """Safely terminate known interfering network services using airmon-ng check kill.

    Only invoked when user explicitly consents.

    Returns:
        tuple: (success: bool, message: str)
    """
    airmon = shutil.which("airmon-ng")
    if not airmon:
        return False, "airmon-ng binary not found in PATH."

    try:
        proc = subprocess.run(
            [airmon, "check", "kill"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        output = proc.stdout.strip()
        logger.info("Executed airmon-ng check kill: %s", output)
        return True, output or "Interfering processes successfully terminated."
    except subprocess.TimeoutExpired:
        logger.error("airmon-ng check kill timed out.")
        return False, "Process termination timed out."
    except Exception as exc:
        logger.error("Error executing airmon-ng check kill: %s", exc)
        return False, f"Failed to terminate processes: {exc}"

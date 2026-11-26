"""Wireless interface and adapter management module for Crackify.
Handles wireless interface detection, monitor mode transitions, capability analysis,
and automatic state restoration.
Developed By: Abdul Basit
"""

import atexit
import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

logger = logging.getLogger("crackify.wireless")


@dataclass
class WirelessAdapter:
    """Represents a physical or virtual wireless network adapter."""
    name: str
    phy: str = ""
    mode: str = "unknown"
    mac: str = ""
    driver: str = ""
    chipset: str = ""
    monitor_capable: Optional[bool] = None
    is_monitor: bool = False
    original_mode: str = "managed"


class InterfaceManager:
    """Manages wireless interfaces, monitor mode switches, and state restoration."""

    def __init__(self):
        self._restoration_registry: Dict[str, str] = {}  # {interface_name: original_mode}
        self._created_monitor_interfaces: Set[str] = set()
        # Register atexit handler to ensure monitor interfaces are cleaned up
        atexit.register(self.restore_all)

    def detect_interfaces(self) -> List[WirelessAdapter]:
        """Detect all available wireless network interfaces on the system.

        Queries iw dev, /sys/class/net, and ip link.

        Returns:
            list of WirelessAdapter instances.
        """
        adapters: List[WirelessAdapter] = []
        iw_bin = shutil.which("iw")

        if not iw_bin:
            logger.warning("iw command not found. Falling back to sysfs inspection.")
            return self._detect_via_sysfs()

        try:
            proc = subprocess.run(
                [iw_bin, "dev"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            if proc.returncode != 0:
                logger.error("iw dev command failed with code %d: %s", proc.returncode, proc.stderr)
                return self._detect_via_sysfs()

            adapters = self._parse_iw_dev_output(proc.stdout)
            # Enrich adapter details from /sys/class/net
            for adapter in adapters:
                self._enrich_adapter_details(adapter)

        except Exception as exc:
            logger.error("Exception during interface detection: %s", exc)
            return self._detect_via_sysfs()

        return adapters

    def _parse_iw_dev_output(self, output: str) -> List[WirelessAdapter]:
        """Parse structured text output from 'iw dev'.

        Args:
            output: stdout text from 'iw dev'.

        Returns:
            list of WirelessAdapter.
        """
        adapters: List[WirelessAdapter] = []
        current_phy = ""
        current_adapter: Optional[WirelessAdapter] = None

        for line in output.splitlines():
            line_str = line.strip()
            if not line_str:
                continue

            # Check for phy declaration (e.g., 'phy#0' or 'phy1')
            phy_match = re.match(r"^phy#?(\d+)", line_str)
            if phy_match:
                current_phy = f"phy{phy_match.group(1)}"
                continue

            # Check for Interface declaration
            if line_str.startswith("Interface "):
                parts = line_str.split()
                if len(parts) >= 2:
                    if current_adapter:
                        adapters.append(current_adapter)
                    iface_name = parts[1]
                    current_adapter = WirelessAdapter(name=iface_name, phy=current_phy)
                continue

            if current_adapter:
                if line_str.startswith("type "):
                    current_adapter.mode = line_str.split()[1].lower()
                    current_adapter.is_monitor = (current_adapter.mode == "monitor")
                elif line_str.startswith("addr "):
                    current_adapter.mac = line_str.split()[1].upper()

        if current_adapter:
            adapters.append(current_adapter)

        return adapters

    def _detect_via_sysfs(self) -> List[WirelessAdapter]:
        """Fallback adapter detection via Linux /sys/class/net."""
        adapters: List[WirelessAdapter] = []
        sysfs_net = Path("/sys/class/net")
        if not sysfs_net.exists():
            return adapters

        try:
            for iface_path in sysfs_net.iterdir():
                if (iface_path / "wireless").exists() or (iface_path / "phy80211").exists():
                    name = iface_path.name
                    adapter = WirelessAdapter(name=name)
                    self._enrich_adapter_details(adapter)
                    adapters.append(adapter)
        except Exception as exc:
            logger.debug("Failed sysfs inspection: %s", exc)

        return adapters

    def _enrich_adapter_details(self, adapter: WirelessAdapter) -> None:
        """Enrich driver, MAC address, and hardware details using /sys and ethtool."""
        iface_dir = Path(f"/sys/class/net/{adapter.name}")
        if not iface_dir.exists():
            return

        # MAC address
        address_file = iface_dir / "address"
        if address_file.exists() and not adapter.mac:
            try:
                adapter.mac = address_file.read_text().strip().upper()
            except Exception:
                pass

        # Driver
        device_driver = iface_dir / "device" / "driver"
        if device_driver.exists():
            try:
                adapter.driver = device_driver.resolve().name
            except Exception:
                pass

        # Check monitor capability if phy is known
        if adapter.phy:
            adapter.monitor_capable = self.check_monitor_capability(adapter.phy)

    def check_monitor_capability(self, phy_or_name: str) -> bool:
        """Check if an adapter's PHY supports monitor mode.

        Args:
            phy_or_name: The phy identifier (e.g. 'phy0') or interface name.

        Returns:
            bool: True if monitor mode is listed under Supported interface modes.
        """
        iw_bin = shutil.which("iw")
        if not iw_bin:
            return False

        # Try 'iw phy <phy> info' or 'iw list'
        phy = phy_or_name if phy_or_name.startswith("phy") else None
        cmd = [iw_bin, "phy", phy, "info"] if phy else [iw_bin, "list"]

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=10)
            if proc.returncode == 0:
                output = proc.stdout
                # Look for "Supported interface modes:" section
                if "Supported interface modes:" in output:
                    modes_section = output.split("Supported interface modes:")[1].split("software interface modes:")[0]
                    # Check for monitor
                    if re.search(r"\bmonitor\b", modes_section, re.IGNORECASE):
                        return True
            return False
        except Exception as exc:
            logger.debug("Error checking monitor capability for %s: %s", phy_or_name, exc)
            return False

    def enable_monitor_mode(self, interface: str) -> Tuple[bool, str, str]:
        """Switch an interface into monitor mode.

        Does not assume resulting monitor interface name ends with 'mon'.
        Records state for clean restoration on exit.

        Args:
            interface: Current interface name (e.g. 'wlan0').

        Returns:
            tuple: (success: bool, monitor_interface_name: str, message: str)
        """
        # First verify current mode
        adapters_before = {a.name: a for a in self.detect_interfaces()}
        if interface not in adapters_before:
            return False, "", f"Interface '{interface}' not found on system."

        current_adapter = adapters_before[interface]
        if current_adapter.is_monitor:
            logger.info("Interface %s is already in monitor mode.", interface)
            return True, interface, f"Interface '{interface}' is already in monitor mode."

        # Register original mode for restoration
        self._restoration_registry[interface] = current_adapter.mode or "managed"

        airmon_bin = shutil.which("airmon-ng")
        if airmon_bin:
            try:
                proc = subprocess.run(
                    [airmon_bin, "start", interface],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=20,
                )
                logger.debug("airmon-ng start output: %s", proc.stdout)

                # Identify the new or changed monitor interface
                adapters_after = self.detect_interfaces()
                for ad in adapters_after:
                    if ad.is_monitor:
                        # If name matches original or phy matches original or ends with mon
                        if ad.name == interface or ad.phy == current_adapter.phy or ad.name == f"{interface}mon":
                            self._created_monitor_interfaces.add(ad.name)
                            return True, ad.name, f"Monitor mode activated on '{ad.name}' via airmon-ng."

            except Exception as exc:
                logger.warning("airmon-ng start failed (%s), attempting native iw transition...", exc)

        # Fallback: Native iw / ip link transition
        ip_bin = shutil.which("ip")
        iw_bin = shutil.which("iw")
        if ip_bin and iw_bin:
            try:
                subprocess.run([ip_bin, "link", "set", interface, "down"], check=True, timeout=5)
                subprocess.run([iw_bin, "dev", interface, "set", "type", "monitor"], check=True, timeout=5)
                subprocess.run([ip_bin, "link", "set", interface, "up"], check=True, timeout=5)

                adapters_after = self.detect_interfaces()
                for ad in adapters_after:
                    if ad.name == interface and ad.is_monitor:
                        self._created_monitor_interfaces.add(interface)
                        return True, interface, f"Monitor mode enabled natively on '{interface}'."
            except Exception as exc:
                logger.error("Native monitor mode transition failed: %s", exc)
                return False, "", f"Failed to enable monitor mode: {exc}"

        return False, "", "Unable to enable monitor mode. Check driver support and root permissions."

    def disable_monitor_mode(self, monitor_interface: str) -> Tuple[bool, str]:
        """Disable monitor mode and restore original managed mode.

        Args:
            monitor_interface: Name of the active monitor interface.

        Returns:
            tuple: (success: bool, message: str)
        """
        airmon_bin = shutil.which("airmon-ng")
        if airmon_bin:
            try:
                proc = subprocess.run(
                    [airmon_bin, "stop", monitor_interface],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=20,
                )
                logger.debug("airmon-ng stop output: %s", proc.stdout)
                if monitor_interface in self._created_monitor_interfaces:
                    self._created_monitor_interfaces.remove(monitor_interface)
                return True, f"Monitor mode stopped on '{monitor_interface}' via airmon-ng."
            except Exception as exc:
                logger.warning("airmon-ng stop failed: %s. Trying native fallback.", exc)

        # Native fallback
        ip_bin = shutil.which("ip")
        iw_bin = shutil.which("iw")
        if ip_bin and iw_bin:
            try:
                subprocess.run([ip_bin, "link", "set", monitor_interface, "down"], check=True, timeout=5)
                subprocess.run([iw_bin, "dev", monitor_interface, "set", "type", "managed"], check=True, timeout=5)
                subprocess.run([ip_bin, "link", "set", monitor_interface, "up"], check=True, timeout=5)
                if monitor_interface in self._created_monitor_interfaces:
                    self._created_monitor_interfaces.remove(monitor_interface)
                return True, f"Interface '{monitor_interface}' restored to managed mode natively."
            except Exception as exc:
                logger.error("Native interface restore failed: %s", exc)
                return False, f"Failed to restore interface: {exc}"

        return False, "Could not disable monitor mode. Neither airmon-ng nor iw commands succeeded."

    def restore_all(self) -> None:
        """Exit handler to restore all altered interfaces to their original state."""
        for iface in list(self._created_monitor_interfaces):
            logger.info("Auto-restoring interface: %s", iface)
            self.disable_monitor_mode(iface)
        self._created_monitor_interfaces.clear()

"""Passive Wi-Fi network discovery and scan parsing module for Crackify.
Uses airodump-ng for strictly passive 802.11 beacon and probe monitoring.
Developed By: Abdul Basit
"""

import csv
import logging
import os
import re
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

logger = logging.getLogger("crackify.scanner")

BSSID_PATTERN = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")


@dataclass
class DiscoveredNetwork:
    """Represents a discovered Wi-Fi Access Point and its security characteristics."""
    bssid: str
    essid: str
    channel: int
    encryption: str
    cipher: str
    auth: str
    power: int
    beacons: int
    data_iv: int
    first_seen: str = ""
    last_seen: str = ""
    is_hidden: bool = False
    security_rating: str = "UNKNOWN"

    def evaluate_security(self) -> str:
        """Evaluate wireless security posture and assign a risk rating."""
        enc = self.encryption.upper()
        ciph = self.cipher.upper()

        if "OPN" in enc or enc == "" or "NONE" in enc:
            return "CRITICAL"  # Open network, unencrypted
        if "WEP" in enc:
            return "HIGH"      # Insecure WEP encryption
        if "WPA3" in enc:
            return "LOW"       # Modern SAE / WPA3
        if "WPA" in enc and "WPA2" not in enc:
            return "HIGH"      # Legacy WPA (TKIP)
        if "TKIP" in ciph:
            return "MEDIUM-HIGH" # WPA2 mixed with legacy TKIP
        if "WPA2" in enc:
            return "MEDIUM"    # Standard WPA2-PSK (susceptible to offline brute force)
        return "UNKNOWN"


class PassiveScanner:
    """Manages passive airodump-ng capture and CSV parsing."""

    def __init__(self, output_dir: Optional[Path] = None):
        self.output_dir = output_dir or (Path(__file__).resolve().parent.parent / "captures" / "temp")
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def run_passive_scan(
        self,
        monitor_interface: str,
        duration_seconds: int = 15,
        channel: Optional[int] = None,
        progress_callback=None,
    ) -> Tuple[List[DiscoveredNetwork], Path]:
        """Execute a passive wireless scan using airodump-ng.

        Args:
            monitor_interface: The wireless interface in monitor mode.
            duration_seconds: Scan duration in seconds.
            channel: Optional fixed channel to monitor.
            progress_callback: Optional callable(remaining_seconds) for UI updates.

        Returns:
            tuple: (discovered_networks: List[DiscoveredNetwork], csv_filepath: Path)
        """
        airodump_bin = shutil.which("airodump-ng")
        if not airodump_bin:
            raise FileNotFoundError("airodump-ng binary is not installed or not in PATH.")

        scan_id = uuid.uuid4().hex[:8]
        prefix = self.output_dir / f"scan_{scan_id}"

        cmd = [
            airodump_bin,
            "--write", str(prefix),
            "--output-format", "csv",
        ]
        if channel:
            cmd.extend(["-c", str(channel)])
        cmd.append(monitor_interface)

        logger.info("Starting passive scan on %s for %d seconds...", monitor_interface, duration_seconds)
        proc = None
        try:
            # Spawn airodump-ng process safely without shell=True
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            # Monitor progress
            remaining = duration_seconds
            while remaining > 0:
                if proc.poll() is not None:
                    # airodump-ng exited prematurely
                    break
                if progress_callback:
                    progress_callback(remaining, duration_seconds)
                time.sleep(1)
                remaining -= 1

            if progress_callback:
                progress_callback(0, duration_seconds)

        finally:
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

        expected_csv = Path(f"{prefix}-01.csv")
        networks: List[DiscoveredNetwork] = []

        if expected_csv.exists():
            networks = self.parse_scan_csv(expected_csv)
            logger.info("Scan complete. Detected %d access points.", len(networks))
        else:
            logger.warning("airodump-ng did not generate expected CSV file: %s", expected_csv)

        return networks, expected_csv

    def parse_scan_csv(self, csv_path: Path) -> List[DiscoveredNetwork]:
        """Parse an airodump-ng CSV output file into DiscoveredNetwork objects.

        Args:
            csv_path: Path to the generated CSV file.

        Returns:
            list of DiscoveredNetwork objects.
        """
        networks: List[DiscoveredNetwork] = []
        if not csv_path.exists():
            return networks

        try:
            content = csv_path.read_text(encoding="latin-1", errors="replace")
        except Exception as exc:
            logger.error("Failed to read CSV %s: %s", csv_path, exc)
            return networks

        lines = content.splitlines()
        ap_section = True
        reader = csv.reader(lines)

        for row in reader:
            if not row:
                continue

            # First column check
            col0 = row[0].strip()

            # Check for transition to Station / Client section
            if "Station MAC" in col0:
                ap_section = False
                continue

            # Skip the AP header row
            if "BSSID" in col0:
                continue

            if not ap_section:
                # We only parse APs in this section
                continue

            # Standard airodump-ng AP row has at least 14 columns:
            # 0: BSSID, 1: First time seen, 2: Last time seen, 3: channel, 4: Speed,
            # 5: Privacy, 6: Cipher, 7: Authentication, 8: Power, 9: # beacons,
            # 10: # IV, 11: LAN IP, 12: ID-length, 13: ESSID, 14: Key
            if len(row) >= 14:
                bssid = col0
                if not BSSID_PATTERN.match(bssid):
                    continue

                first_seen = row[1].strip()
                last_seen = row[2].strip()

                try:
                    channel = int(row[3].strip())
                except ValueError:
                    channel = 0

                privacy = row[5].strip()
                cipher = row[6].strip()
                auth = row[7].strip()

                try:
                    power = int(row[8].strip())
                except ValueError:
                    power = -1

                try:
                    beacons = int(row[9].strip())
                except ValueError:
                    beacons = 0

                try:
                    data_iv = int(row[10].strip())
                except ValueError:
                    data_iv = 0

                # In case ESSID has commas, airodump-ng csv reader handles it,
                # but if there are extra trailing elements before Key:
                essid = row[13].strip()

                # Detect hidden SSIDs
                is_hidden = False
                if not essid or essid == r"\x00" * len(essid) or "<length: 0>" in essid:
                    essid = f"[Hidden SSID ({bssid})]"
                    is_hidden = True

                net = DiscoveredNetwork(
                    bssid=bssid,
                    essid=essid,
                    channel=channel,
                    encryption=privacy,
                    cipher=cipher,
                    auth=auth,
                    power=power,
                    beacons=beacons,
                    data_iv=data_iv,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    is_hidden=is_hidden,
                )
                net.security_rating = net.evaluate_security()
                networks.append(net)

        return networks

    def cleanup_scan_files(self, keep_latest: bool = False) -> None:
        """Remove temporary scan files generated by airodump-ng."""
        try:
            for item in self.output_dir.iterdir():
                if item.is_file() and (item.name.startswith("scan_") or item.name.startswith("dump_")):
                    item.unlink(missing_ok=True)
            logger.debug("Cleaned up temporary scan artifacts in %s", self.output_dir)
        except Exception as exc:
            logger.debug("Failed cleaning scan files: %s", exc)

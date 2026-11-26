"""Offline packet capture analyzer module for Crackify.
Performs format validation, packet header inspection, and EAPOL handshake detection
without active attacks or password cracking.
Developed By: Abdul Basit
"""

import logging
import os
import re
import shutil
import struct
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger("crackify.capture_analyzer")

# Magic numbers for PCAP and PCAP-NG formats
PCAP_MAGIC_MICRO_BE = b"\xa1\xb2\xc3\xd4"
PCAP_MAGIC_MICRO_LE = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_NANO_BE = b"\xa1\xb2\x3c\x4d"
PCAP_MAGIC_NANO_LE = b"\x4d\x3c\xb2\xa1"
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


@dataclass
class TargetInCapture:
    """Represents a wireless target discovered within an offline capture file."""
    index: int
    bssid: str
    essid: str
    encryption: str
    handshake_status: str
    has_handshake: bool = False
    has_pmkid: bool = False
    packet_count: int = 0


@dataclass
class CaptureAnalysisResult:
    """Detailed summary of capture file validation and inspection."""
    filepath: Path
    file_size_bytes: int = 0
    file_type: str = "Unknown"
    is_valid: bool = False
    total_packets: int = 0
    link_type: str = "Unknown"
    targets: List[TargetInCapture] = field(default_factory=list)
    has_handshake: bool = False
    has_pmkid: bool = False
    error_message: str = ""


class CaptureAnalyzer:
    """Validates and analyzes .cap, .pcap, and .pcapng wireless capture files."""

    def validate_format(self, filepath: Path) -> Tuple[bool, str, str]:
        """Validate whether a file exists and matches known PCAP/PCAP-NG headers.

        Args:
            filepath: Path to the target capture file.

        Returns:
            tuple: (is_valid: bool, format_description: str, error_message: str)
        """
        if not filepath.exists():
            return False, "Non-existent", f"File '{filepath}' does not exist."

        if not filepath.is_file():
            return False, "Not a file", f"Path '{filepath}' is not a regular file."

        size = filepath.stat().st_size
        if size < 24:
            return False, "Truncated", "File is smaller than minimum PCAP header size (24 bytes)."

        try:
            with filepath.open("rb") as f:
                header = f.read(4)

            if header in (PCAP_MAGIC_MICRO_BE, PCAP_MAGIC_MICRO_LE):
                return True, "Standard PCAP (Microsecond)", ""
            if header in (PCAP_MAGIC_NANO_BE, PCAP_MAGIC_NANO_LE):
                return True, "Nanosecond PCAP", ""
            if header == PCAPNG_MAGIC:
                return True, "PCAP-NG Format", ""

            return False, "Unknown/Invalid", f"Invalid magic bytes ({header.hex()}). Not a standard PCAP or PCAP-NG file."

        except Exception as exc:
            logger.error("Failed to read header of %s: %s", filepath, exc)
            return False, "Read Error", str(exc)

    def analyze_capture(self, filepath: Path) -> CaptureAnalysisResult:
        """Perform comprehensive offline inspection of a capture file.

        Args:
            filepath: Path to the capture file.

        Returns:
            CaptureAnalysisResult containing format, packet stats, and handshake detection.
        """
        result = CaptureAnalysisResult(filepath=filepath)
        if not filepath.exists():
            result.error_message = f"File not found: {filepath}"
            return result

        result.file_size_bytes = filepath.stat().st_size

        is_valid, format_desc, err = self.validate_format(filepath)
        result.is_valid = is_valid
        result.file_type = format_desc
        result.error_message = err

        if not is_valid:
            return result

        # First count packets using native parser
        try:
            packet_count, link_type = self._parse_pcap_packets(filepath)
            result.total_packets = packet_count
            result.link_type = link_type
        except Exception as exc:
            logger.debug("Native PCAP counting encountered: %s", exc)

        # Inspect wireless targets and handshakes using aircrack-ng if available
        aircrack_bin = shutil.which("aircrack-ng")
        if aircrack_bin:
            self._inspect_via_aircrack(aircrack_bin, filepath, result)
        else:
            logger.info("aircrack-ng not available for detailed handshake parsing; using native heuristics.")

        return result

    def _parse_pcap_packets(self, filepath: Path) -> Tuple[int, str]:
        """Pure-Python parser to count frames and detect link layer type in PCAP."""
        with filepath.open("rb") as f:
            header = f.read(24)
            if len(header) < 24:
                return 0, "Corrupt"

            magic = header[:4]
            endian = ">" if magic in (PCAP_MAGIC_MICRO_BE, PCAP_MAGIC_NANO_BE) else "<"

            try:
                magic_num, v_major, v_minor, thiszone, sigfigs, snaplen, network = struct.unpack(
                    f"{endian}IHHIIII", header
                )
            except Exception:
                return 0, "Unknown"

            link_types = {
                1: "Ethernet (1)",
                105: "IEEE 802.11 Wireless (105)",
                127: "IEEE 802.11 Radiotap Header (127)",
            }
            link_desc = link_types.get(network, f"Link Type {network}")

            # Read packet records
            packet_count = 0
            while True:
                rec_hdr = f.read(16)
                if len(rec_hdr) < 16:
                    break
                ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f"{endian}IIII", rec_hdr)
                if incl_len <= 0 or incl_len > snaplen + 65536:
                    # Sanity boundary check
                    break
                f.seek(incl_len, os.SEEK_CUR)
                packet_count += 1

            return packet_count, link_desc

    def _inspect_via_aircrack(
        self,
        aircrack_bin: str,
        filepath: Path,
        result: CaptureAnalysisResult,
    ) -> None:
        """Execute aircrack-ng to inspect networks and handshake presence.

        Does NOT attempt password cracking (no wordlist is provided).
        """
        try:
            # Running aircrack-ng with a capture file without wordlist prints the network list
            proc = subprocess.run(
                [aircrack_bin, str(filepath)],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            output = proc.stdout + proc.stderr
            targets = self.parse_aircrack_output(output)
            result.targets = targets

            for t in targets:
                if t.has_handshake:
                    result.has_handshake = True
                if t.has_pmkid:
                    result.has_pmkid = True

        except subprocess.TimeoutExpired:
            logger.warning("aircrack-ng capture inspection timed out.")
        except Exception as exc:
            logger.error("aircrack-ng capture inspection failed: %s", exc)

    def parse_aircrack_output(self, output: str) -> List[TargetInCapture]:
        """Parse text table output of aircrack-ng into TargetInCapture objects.

        Example output line:
        1  00:11:22:33:44:55  HomeNetwork               WPA (1 handshake)
        2  AA:BB:CC:DD:EE:FF  OfficeWiFi                WPA (with PMKID)
        """
        targets: List[TargetInCapture] = []
        lines = output.splitlines()

        # Regex to match: Index, BSSID, ESSID, Encryption / Handshake
        target_re = re.compile(
            r"^\s*(\d+)\s+([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\s+(.*?)\s{2,}(.+)$"
        )

        for line in lines:
            match = target_re.match(line)
            if match:
                idx = int(match.group(1))
                bssid = match.group(2).upper()
                essid = match.group(3).strip()
                enc_info = match.group(4).strip()

                has_handshake = "handshake" in enc_info.lower() and "0 handshake" not in enc_info.lower()
                has_pmkid = "pmkid" in enc_info.lower()

                targets.append(
                    TargetInCapture(
                        index=idx,
                        bssid=bssid,
                        essid=essid if essid else "[Hidden]",
                        encryption=enc_info,
                        handshake_status=enc_info,
                        has_handshake=has_handshake,
                        has_pmkid=has_pmkid,
                    )
                )

        return targets

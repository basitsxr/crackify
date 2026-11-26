"""Tests for modules.capture_analyzer.
"""

import shutil
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from modules.capture_analyzer import CaptureAnalyzer, TargetInCapture

MOCK_AIRCRACK_OUTPUT = """
Opening /tmp/test.cap
Reading packets, please wait...

   #  BSSID              ESSID                     Encryption
   1  00:11:22:33:44:55  SecureCorp                WPA (1 handshake)
   2  AA:BB:CC:DD:EE:FF  LabNetwork                WPA (with PMKID)
   3  11:22:33:44:55:66  OpenTest                  WEP (0 handshake)

Index number of target network ? 
"""


class TestCaptureAnalyzer(unittest.TestCase):

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp())
        self.analyzer = CaptureAnalyzer()

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_validate_missing_file(self):
        p = self.temp_dir / "nonexistent.cap"
        is_valid, desc, err = self.analyzer.validate_format(p)
        self.assertFalse(is_valid)
        self.assertIn("does not exist", err)

    def test_validate_truncated_file(self):
        p = self.temp_dir / "small.cap"
        p.write_bytes(b"\xd4\xc3\xb2\xa1\x02\x00")  # Only 6 bytes
        is_valid, desc, err = self.analyzer.validate_format(p)
        self.assertFalse(is_valid)
        self.assertIn("smaller than minimum", err)

    def test_validate_standard_pcap_be(self):
        p = self.temp_dir / "standard_be.cap"
        header = b"\xa1\xb2\xc3\xd4" + struct.pack(">HHIIII", 2, 4, 0, 0, 65535, 105)
        p.write_bytes(header)
        is_valid, desc, err = self.analyzer.validate_format(p)
        self.assertTrue(is_valid)
        self.assertIn("Standard PCAP", desc)

    def test_validate_standard_pcap_le(self):
        p = self.temp_dir / "standard_le.cap"
        # 24-byte standard PCAP LE header
        header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 105)
        p.write_bytes(header)
        is_valid, desc, err = self.analyzer.validate_format(p)
        self.assertTrue(is_valid)
        self.assertIn("Standard PCAP", desc)

    def test_validate_nanosecond_pcap(self):
        p = self.temp_dir / "nano.cap"
        header = b"\x4d\x3c\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 105)
        p.write_bytes(header)
        is_valid, desc, err = self.analyzer.validate_format(p)
        self.assertTrue(is_valid)
        self.assertIn("Nanosecond PCAP", desc)

    def test_validate_pcapng(self):
        p = self.temp_dir / "test.pcapng"
        header = b"\x0a\x0d\x0d\x0a" + b"\x00" * 24
        p.write_bytes(header)
        is_valid, desc, err = self.analyzer.validate_format(p)
        self.assertTrue(is_valid)
        self.assertIn("PCAP-NG", desc)

    def test_validate_invalid_file(self):
        p = self.temp_dir / "random.txt"
        p.write_bytes(b"This is just a regular text file not a pcap!!")
        is_valid, desc, err = self.analyzer.validate_format(p)
        self.assertFalse(is_valid)
        self.assertIn("Invalid magic bytes", err)

    def test_parse_pcap_packets_and_count(self):
        p = self.temp_dir / "packets.cap"
        # Write 24 byte global header (Link type 105: IEEE 802.11)
        global_hdr = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 105)
        # Write 2 packet records (each 16 byte record header + 10 byte payload)
        pkt1_hdr = struct.pack("<IIII", 1000, 0, 10, 10)
        pkt1_data = b"0123456789"
        pkt2_hdr = struct.pack("<IIII", 1001, 0, 10, 10)
        pkt2_data = b"abcdefghij"

        p.write_bytes(global_hdr + pkt1_hdr + pkt1_data + pkt2_hdr + pkt2_data)

        count, link_type = self.analyzer._parse_pcap_packets(p)
        self.assertEqual(count, 2)
        self.assertIn("802.11", link_type)

    def test_parse_aircrack_output(self):
        targets = self.analyzer.parse_aircrack_output(MOCK_AIRCRACK_OUTPUT)
        self.assertEqual(len(targets), 3)

        # Target 1: Handshake
        t1 = targets[0]
        self.assertEqual(t1.index, 1)
        self.assertEqual(t1.bssid, "00:11:22:33:44:55")
        self.assertEqual(t1.essid, "SecureCorp")
        self.assertTrue(t1.has_handshake)
        self.assertFalse(t1.has_pmkid)

        # Target 2: PMKID
        t2 = targets[1]
        self.assertEqual(t2.index, 2)
        self.assertEqual(t2.bssid, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(t2.essid, "LabNetwork")
        self.assertFalse(t2.has_handshake)
        self.assertTrue(t2.has_pmkid)

        # Target 3: No handshake
        t3 = targets[2]
        self.assertFalse(t3.has_handshake)
        self.assertFalse(t3.has_pmkid)


if __name__ == "__main__":
    unittest.main()

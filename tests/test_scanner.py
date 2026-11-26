"""Tests for modules.scanner.
"""

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from modules.scanner import DiscoveredNetwork, PassiveScanner

SAMPLE_AIRODUMP_CSV = """
BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
00:11:22:33:44:55, 2026-11-26 12:00:00, 2026-11-26 12:05:00,  6,  54, WPA2, CCMP, PSK, -65, 120, 45, 0.0.0.0, 10, CorpWiFi, 
AA:BB:CC:DD:EE:FF, 2026-11-26 12:00:00, 2026-11-26 12:05:00, 11,  54, OPN, , , -80, 50, 0, 0.0.0.0, 8, GuestNet, 
11:22:33:44:55:66, 2026-11-26 12:00:00, 2026-11-26 12:05:00,  1,  54, WEP, WEP40, , -70, 80, 1200, 0.0.0.0, 7, LegacyAP, 
22:33:44:55:66:77, 2026-11-26 12:00:00, 2026-11-26 12:05:00,  1,  54, WPA2 WPA, TKIP, PSK, -72, 90, 15, 0.0.0.0, 12, MixedTKIP, 
33:44:55:66:77:88, 2026-11-26 12:00:00, 2026-11-26 12:05:00, 36, 130, WPA3, CCMP, SAE, -55, 300, 80, 0.0.0.0, 9, ModernWPA3, 
44:55:66:77:88:99, 2026-11-26 12:00:00, 2026-11-26 12:05:00,  6,  54, WPA2, CCMP, PSK, -78, 40, 2, 0.0.0.0, 0, <length: 0>, 
55:66:77:88:99:00, 2026-11-26 12:00:00, 2026-11-26 12:05:00,  6,  54, WPA2, CCMP, PSK, -75, 40, 2, 0.0.0.0, 15, "Coffee, Tea, WiFi", 

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
99:88:77:66:55:44, 2026-11-26 12:01:00, 2026-11-26 12:05:00, -60, 30, 00:11:22:33:44:55, CorpWiFi
"""


class TestScanner(unittest.TestCase):

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp())
        self.scanner = PassiveScanner(output_dir=self.temp_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_parse_scan_csv(self):
        csv_file = self.temp_dir / "test_scan-01.csv"
        csv_file.write_text(SAMPLE_AIRODUMP_CSV, encoding="latin-1")

        networks = self.scanner.parse_scan_csv(csv_file)
        # Should parse the 7 APs and NOT parse the client station row
        self.assertEqual(len(networks), 7)

        # 1: CorpWiFi (WPA2 CCMP PSK) -> MEDIUM
        n1 = networks[0]
        self.assertEqual(n1.bssid, "00:11:22:33:44:55")
        self.assertEqual(n1.essid, "CorpWiFi")
        self.assertEqual(n1.channel, 6)
        self.assertEqual(n1.power, -65)
        self.assertEqual(n1.security_rating, "MEDIUM")

        # 2: GuestNet (OPN) -> CRITICAL
        n2 = networks[1]
        self.assertEqual(n2.bssid, "AA:BB:CC:DD:EE:FF")
        self.assertEqual(n2.security_rating, "CRITICAL")

        # 3: LegacyAP (WEP) -> HIGH
        n3 = networks[2]
        self.assertEqual(n3.bssid, "11:22:33:44:55:66")
        self.assertEqual(n3.security_rating, "HIGH")

        # 4: MixedTKIP (TKIP) -> MEDIUM-HIGH
        n4 = networks[3]
        self.assertEqual(n4.security_rating, "MEDIUM-HIGH")

        # 5: ModernWPA3 (WPA3 SAE) -> LOW
        n5 = networks[4]
        self.assertEqual(n5.security_rating, "LOW")

        # 6: Hidden SSID (<length: 0>)
        n6 = networks[5]
        self.assertTrue(n6.is_hidden)
        self.assertIn("Hidden SSID", n6.essid)

        # 7: Comma in ESSID ("Coffee, Tea, WiFi")
        n7 = networks[6]
        self.assertIn("Coffee", n7.essid)

    def test_parse_empty_or_nonexistent_csv(self):
        non_existent = self.temp_dir / "does_not_exist.csv"
        res = self.scanner.parse_scan_csv(non_existent)
        self.assertEqual(res, [])

    @patch("shutil.which", return_value=None)
    def test_run_passive_scan_missing_binary(self, mock_which):
        with self.assertRaises(FileNotFoundError):
            self.scanner.run_passive_scan(monitor_interface="wlan0mon")

    def test_evaluate_security_ratings(self):
        # Open network
        n_open = DiscoveredNetwork("00:11:22:33:44:55", "Open", 1, "OPN", "", "", -70, 10, 0)
        self.assertEqual(n_open.evaluate_security(), "CRITICAL")

        # WEP network
        n_wep = DiscoveredNetwork("00:11:22:33:44:55", "WEP", 1, "WEP", "WEP40", "", -70, 10, 0)
        self.assertEqual(n_wep.evaluate_security(), "HIGH")

        # WPA-only
        n_wpa = DiscoveredNetwork("00:11:22:33:44:55", "WPA1", 1, "WPA", "TKIP", "PSK", -70, 10, 0)
        self.assertEqual(n_wpa.evaluate_security(), "HIGH")

        # WPA2 with TKIP
        n_tkip = DiscoveredNetwork("00:11:22:33:44:55", "Mixed", 1, "WPA2", "TKIP", "PSK", -70, 10, 0)
        self.assertEqual(n_tkip.evaluate_security(), "MEDIUM-HIGH")

        # WPA2 with CCMP
        n_wpa2 = DiscoveredNetwork("00:11:22:33:44:55", "WPA2", 1, "WPA2", "CCMP", "PSK", -70, 10, 0)
        self.assertEqual(n_wpa2.evaluate_security(), "MEDIUM")

        # WPA3
        n_wpa3 = DiscoveredNetwork("00:11:22:33:44:55", "WPA3", 1, "WPA3", "CCMP", "SAE", -70, 10, 0)
        self.assertEqual(n_wpa3.evaluate_security(), "LOW")

    def test_cleanup_scan_files(self):
        f1 = self.temp_dir / "scan_12345-01.csv"
        f2 = self.temp_dir / "dump_67890.cap"
        f1.touch()
        f2.touch()
        self.assertTrue(f1.exists())
        self.assertTrue(f2.exists())

        self.scanner.cleanup_scan_files()
        self.assertFalse(f1.exists())
        self.assertFalse(f2.exists())


if __name__ == "__main__":
    unittest.main()

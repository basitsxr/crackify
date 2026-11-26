"""Tests for modules.report_generator.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from modules.capture_analyzer import CaptureAnalysisResult, TargetInCapture
from modules.report_generator import ReportGenerator
from modules.scanner import DiscoveredNetwork


class TestReportGenerator(unittest.TestCase):

    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp())
        self.report_gen = ReportGenerator(reports_dir=self.temp_dir)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_generate_audit_report_full(self):
        networks = [
            DiscoveredNetwork(
                bssid="00:11:22:33:44:55",
                essid="OpenWiFi",
                channel=1,
                encryption="OPN",
                cipher="",
                auth="",
                power=-70,
                beacons=100,
                data_iv=0,
                security_rating="CRITICAL",
            ),
            DiscoveredNetwork(
                bssid="AA:BB:CC:DD:EE:FF",
                essid="SecureCorp",
                channel=6,
                encryption="WPA2",
                cipher="CCMP",
                auth="PSK",
                power=-60,
                beacons=200,
                data_iv=40,
                security_rating="MEDIUM",
            ),
        ]

        cap_result = CaptureAnalysisResult(
            filepath=Path("/tmp/sample.pcap"),
            file_size_bytes=1024,
            file_type="Standard PCAP",
            is_valid=True,
            total_packets=50,
            link_type="802.11 Radiotap",
            has_handshake=True,
            targets=[
                TargetInCapture(
                    index=1,
                    bssid="AA:BB:CC:DD:EE:FF",
                    essid="SecureCorp",
                    encryption="WPA (1 handshake)",
                    handshake_status="WPA (1 handshake)",
                    has_handshake=True,
                )
            ],
        )

        md_path, json_path = self.report_gen.generate_audit_report(
            networks=networks,
            capture_result=cap_result,
            auditor_name="Abdul Basit",
            scope_description="Lab Audit",
        )

        self.assertTrue(md_path.exists())
        self.assertTrue(json_path.exists())

        # Verify JSON content
        json_data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(json_data["metadata"]["auditor"], "Abdul Basit")
        self.assertEqual(json_data["summary"]["total_networks_discovered"], 2)
        self.assertEqual(json_data["summary"]["risk_distribution"]["CRITICAL"], 1)
        self.assertEqual(json_data["summary"]["risk_distribution"]["MEDIUM"], 1)
        self.assertTrue(json_data["capture_analysis"]["has_handshake"])

        # Verify Markdown content
        md_text = md_path.read_text(encoding="utf-8")
        self.assertIn("Crackify", md_text)
        self.assertIn("Abdul Basit", md_text)
        self.assertIn("OpenWiFi", md_text)
        self.assertIn("SecureCorp", md_text)
        self.assertIn("CRITICAL", md_text)
        self.assertIn("Eliminate Unencrypted / Open Wireless Networks", md_text)
        self.assertIn("Authorized Testing Notice", md_text)

    def test_generate_empty_report(self):
        md_path, json_path = self.report_gen.generate_audit_report(
            networks=[],
            capture_result=None,
        )
        self.assertTrue(md_path.exists())
        self.assertTrue(json_path.exists())

        json_data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(json_data["summary"]["total_networks_discovered"], 0)
        self.assertIsNone(json_data["capture_analysis"])


if __name__ == "__main__":
    unittest.main()

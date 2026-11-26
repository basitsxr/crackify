"""Tests for modules.wireless.
"""

import subprocess
import unittest
from unittest.mock import MagicMock, patch

from modules.wireless import InterfaceManager, WirelessAdapter

MOCK_IW_DEV_OUTPUT = """
phy#0
\tInterface wlan0
\t\tifindex 3
\t\twdev 0x1
\t\taddr 00:11:22:33:44:55
\t\ttype managed
\t\ttxpower 20.00 dBm
phy#1
\tInterface wlx00c0ca981234
\t\tifindex 4
\t\twdev 0x100000001
\t\taddr aa:bb:cc:dd:ee:ff
\t\ttype monitor
\t\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz
"""

MOCK_IW_LIST_MONITOR_SUPPORTED = """
Wiphy phy0
\tmax # scan SSIDs: 4
\tSupported interface modes:
\t\t * IBSS
\t\t * managed
\t\t * AP
\t\t * AP/VLAN
\t\t * monitor
\t\t * P2P-client
\t\t * P2P-GO
\tsupported commands:
"""

MOCK_IW_LIST_NO_MONITOR = """
Wiphy phy0
\tSupported interface modes:
\t\t * managed
\t\t * AP
"""


class TestWireless(unittest.TestCase):

    def setUp(self):
        self.mgr = InterfaceManager()

    def test_parse_iw_dev_output(self):
        adapters = self.mgr._parse_iw_dev_output(MOCK_IW_DEV_OUTPUT)
        self.assertEqual(len(adapters), 2)

        # First adapter: wlan0 (managed)
        ad1 = adapters[0]
        self.assertEqual(ad1.name, "wlan0")
        self.assertEqual(ad1.phy, "phy0")
        self.assertEqual(ad1.mode, "managed")
        self.assertEqual(ad1.mac, "00:11:22:33:44:55")
        self.assertFalse(ad1.is_monitor)

        # Second adapter: wlx00c0ca981234 (monitor - does not end with 'mon')
        ad2 = adapters[1]
        self.assertEqual(ad2.name, "wlx00c0ca981234")
        self.assertEqual(ad2.phy, "phy1")
        self.assertEqual(ad2.mode, "monitor")
        self.assertEqual(ad2.mac, "AA:BB:CC:DD:EE:FF")
        self.assertTrue(ad2.is_monitor)

    @patch("shutil.which", return_value="/usr/sbin/iw")
    @patch("subprocess.run")
    def test_check_monitor_capability_supported(self, mock_run, mock_which):
        mock_run.return_value = subprocess.CompletedProcess(
            args=["iw", "phy", "phy0", "info"],
            returncode=0,
            stdout=MOCK_IW_LIST_MONITOR_SUPPORTED,
            stderr="",
        )
        supported = self.mgr.check_monitor_capability("phy0")
        self.assertTrue(supported)

    @patch("shutil.which", return_value="/usr/sbin/iw")
    @patch("subprocess.run")
    def test_check_monitor_capability_unsupported(self, mock_run, mock_which):
        mock_run.return_value = subprocess.CompletedProcess(
            args=["iw", "phy", "phy0", "info"],
            returncode=0,
            stdout=MOCK_IW_LIST_NO_MONITOR,
            stderr="",
        )
        supported = self.mgr.check_monitor_capability("phy0")
        self.assertFalse(supported)

    @patch.object(InterfaceManager, "detect_interfaces")
    def test_enable_monitor_mode_already_monitor(self, mock_detect):
        mock_detect.return_value = [
            WirelessAdapter(name="wlan0mon", is_monitor=True, mode="monitor")
        ]
        success, iface, msg = self.mgr.enable_monitor_mode("wlan0mon")
        self.assertTrue(success)
        self.assertEqual(iface, "wlan0mon")
        self.assertIn("already in monitor mode", msg)

    @patch.object(InterfaceManager, "detect_interfaces")
    def test_enable_monitor_mode_nonexistent_interface(self, mock_detect):
        mock_detect.return_value = [
            WirelessAdapter(name="wlan0", is_monitor=False, mode="managed")
        ]
        success, iface, msg = self.mgr.enable_monitor_mode("wlan99")
        self.assertFalse(success)
        self.assertEqual(iface, "")
        self.assertIn("not found", msg)

    @patch("shutil.which")
    @patch("subprocess.run")
    @patch.object(InterfaceManager, "detect_interfaces")
    def test_enable_monitor_mode_airmon_success(self, mock_detect, mock_run, mock_which):
        mock_which.side_effect = lambda cmd: f"/usr/sbin/{cmd}"
        # Before: wlan0 is managed
        # After: wlan0mon is monitor
        mock_detect.side_effect = [
            [WirelessAdapter(name="wlan0", phy="phy0", is_monitor=False, mode="managed")],
            [WirelessAdapter(name="wlan0mon", phy="phy0", is_monitor=True, mode="monitor")],
        ]
        mock_run.return_value = subprocess.CompletedProcess(
            args=["airmon-ng", "start", "wlan0"],
            returncode=0,
            stdout="monitor mode enabled on wlan0mon",
            stderr="",
        )

        success, iface, msg = self.mgr.enable_monitor_mode("wlan0")
        self.assertTrue(success)
        self.assertEqual(iface, "wlan0mon")
        self.assertIn("activated", msg)
        self.assertIn("wlan0mon", self.mgr._created_monitor_interfaces)

    @patch("shutil.which")
    @patch("subprocess.run")
    def test_disable_monitor_mode(self, mock_run, mock_which):
        mock_which.side_effect = lambda cmd: f"/usr/sbin/{cmd}"
        mock_run.return_value = subprocess.CompletedProcess(
            args=["airmon-ng", "stop", "wlan0mon"],
            returncode=0,
            stdout="monitor mode stopped",
            stderr="",
        )
        self.mgr._created_monitor_interfaces.add("wlan0mon")
        success, msg = self.mgr.disable_monitor_mode("wlan0mon")
        self.assertTrue(success)
        self.assertNotIn("wlan0mon", self.mgr._created_monitor_interfaces)


    @patch("shutil.which")
    @patch("subprocess.run")
    @patch.object(InterfaceManager, "detect_interfaces")
    def test_enable_monitor_mode_native_fallback(self, mock_detect, mock_run, mock_which):
        # airmon-ng is missing, ip and iw are present
        def fake_which(cmd):
            return f"/sbin/{cmd}" if cmd in ("ip", "iw") else None
        mock_which.side_effect = fake_which

        mock_detect.side_effect = [
            [WirelessAdapter(name="wlan0", phy="phy0", is_monitor=False, mode="managed")],
            [WirelessAdapter(name="wlan0", phy="phy0", is_monitor=True, mode="monitor")],
        ]
        mock_run.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

        success, iface, msg = self.mgr.enable_monitor_mode("wlan0")
        self.assertTrue(success)
        self.assertEqual(iface, "wlan0")
        self.assertIn("enabled natively", msg)
        self.assertIn("wlan0", self.mgr._created_monitor_interfaces)

    def test_restore_all(self):
        with patch.object(self.mgr, "disable_monitor_mode") as mock_disable:
            self.mgr._created_monitor_interfaces.add("wlan0mon")
            self.mgr.restore_all()
            mock_disable.assert_called_once_with("wlan0mon")
            self.assertEqual(len(self.mgr._created_monitor_interfaces), 0)


if __name__ == "__main__":
    unittest.main()

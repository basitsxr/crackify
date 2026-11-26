"""Tests for modules.system_check.
"""

import subprocess
import unittest
from unittest.mock import MagicMock, patch

from modules.system_check import (
    check_dependencies,
    check_rfkill_blocks,
    check_tool_installed,
    get_system_environment,
    is_root,
    kill_interfering_processes,
)


class TestSystemCheck(unittest.TestCase):

    def test_get_system_environment(self):
        env = get_system_environment()
        self.assertIn("os", env)
        self.assertIn("platform", env)
        self.assertIn("python_version", env)
        self.assertIn("is_linux", env)
        self.assertIsInstance(env["is_linux"], bool)

    def test_check_tool_installed_nonexistent(self):
        installed, path = check_tool_installed("non_existent_tool_12345_xyz")
        self.assertFalse(installed)
        self.assertEqual(path, "")

    @patch("shutil.which")
    def test_check_dependencies_missing_required(self, mock_which):
        # Simulate only 'ip' being installed
        def fake_which(cmd):
            return "/bin/ip" if cmd == "ip" else None

        mock_which.side_effect = fake_which
        deps = check_dependencies()

        self.assertFalse(deps["all_required_present"])
        self.assertIn("aircrack-ng", deps["missing_required"])
        self.assertIn("airmon-ng", deps["missing_required"])
        self.assertIn("airodump-ng", deps["missing_required"])
        self.assertIn("iw", deps["missing_required"])
        self.assertTrue(deps["required"]["ip"]["installed"])

    @patch("shutil.which")
    def test_check_dependencies_all_present(self, mock_which):
        mock_which.return_value = "/usr/bin/tool"
        deps = check_dependencies()
        self.assertTrue(deps["all_required_present"])
        self.assertEqual(len(deps["missing_required"]), 0)

    @patch("shutil.which", return_value=None)
    def test_kill_interfering_processes_no_binary(self, mock_which):
        success, msg = kill_interfering_processes()
        self.assertFalse(success)
        self.assertIn("not found", msg)

    @patch("shutil.which", return_value="/usr/sbin/airmon-ng")
    @patch("subprocess.run")
    def test_kill_interfering_processes_success(self, mock_run, mock_which):
        mock_run.return_value = subprocess.CompletedProcess(
            args=["airmon-ng", "check", "kill"],
            returncode=0,
            stdout="Killing interfering processes: wpa_supplicant, NetworkManager",
            stderr="",
        )
        success, msg = kill_interfering_processes()
        self.assertTrue(success)
        self.assertIn("Killing interfering processes", msg)

    @patch("shutil.which", return_value="/usr/sbin/rfkill")
    @patch("subprocess.run")
    def test_check_rfkill_blocks(self, mock_run, mock_which):
        mock_run.return_value = subprocess.CompletedProcess(
            args=["rfkill", "list", "wifi"],
            returncode=0,
            stdout="0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n",
            stderr="",
        )
        blocks = check_rfkill_blocks()
        self.assertEqual(len(blocks), 1)
        self.assertIn("SOFT BLOCKED", blocks[0])

    def test_is_root_callable(self):
        res = is_root()
        self.assertIsInstance(res, bool)


if __name__ == "__main__":
    unittest.main()

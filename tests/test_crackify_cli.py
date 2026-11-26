"""Tests for CLI menu interactions and CrackifyApp error handling.
"""

import unittest
from unittest.mock import MagicMock, patch

from crackify import CrackifyApp


class TestCrackifyCLI(unittest.TestCase):

    def setUp(self):
        self.app = CrackifyApp()

    @patch("sys.exit", side_effect=SystemExit(0))
    def test_cleanup_and_exit(self, mock_exit):
        with patch("builtins.print"):
            with self.assertRaises(SystemExit):
                self.app.cleanup_and_exit()
        mock_exit.assert_called_once_with(0)

    @patch("builtins.input", side_effect=["9"])
    @patch("sys.exit", side_effect=SystemExit(0))
    def test_run_menu_exit(self, mock_exit, mock_input):
        with patch("builtins.print"):
            with self.assertRaises(SystemExit):
                self.app.run()
        mock_exit.assert_called_once_with(0)

    @patch("builtins.input", side_effect=["invalid", "9"])
    @patch("sys.exit", side_effect=SystemExit(0))
    def test_run_menu_invalid_then_exit(self, mock_exit, mock_input):
        with patch("builtins.print"):
            with self.assertRaises(SystemExit):
                self.app.run()
        mock_exit.assert_called_once_with(0)

    @patch("builtins.input", side_effect=["c"])
    @patch.object(CrackifyApp, "option_detect_adapters", return_value=[])
    def test_option_check_monitor_mode_no_adapters(self, mock_detect, mock_input):
        with patch("builtins.print"):
            self.app.option_check_monitor_mode()

    @patch("builtins.input", side_effect=[""])
    def test_option_inspect_capture_empty_input(self, mock_input):
        with patch("builtins.print"):
            self.app.option_inspect_capture()


if __name__ == "__main__":
    unittest.main()

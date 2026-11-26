#!/usr/bin/env python3
"""Crackify - Wireless Security Auditing Suite
A safe, professional, authorization-only wireless auditing and analysis tool built around Aircrack-ng.

Developer: Abdul Basit
Version: 2.0.0
"""

import atexit
import logging
import os
import signal
import sys
import time
from pathlib import Path
from typing import List, Optional

# Ensure project root is in sys.path
PROJECT_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from modules.capture_analyzer import CaptureAnalysisResult, CaptureAnalyzer
from modules.report_generator import ReportGenerator
from modules.scanner import DiscoveredNetwork, PassiveScanner
from modules.system_check import (
    check_dependencies,
    check_rfkill_blocks,
    get_system_environment,
    is_root,
    kill_interfering_processes,
)
from modules.wireless import InterfaceManager, WirelessAdapter

# ANSI Color Codes
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
MAGENTA = "\033[95m"
CYAN = "\033[96m"
WHITE = "\033[97m"
BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"

# Application Directories
LOGS_DIR = PROJECT_ROOT / "logs"
REPORTS_DIR = PROJECT_ROOT / "reports"
CAPTURES_DIR = PROJECT_ROOT / "captures"

LOGS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
CAPTURES_DIR.mkdir(parents=True, exist_ok=True)

# Setup logging
log_file = LOGS_DIR / "crackify.log"
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(log_file, encoding="utf-8"),
    ],
)
logger = logging.getLogger("crackify.main")


def banner():
    """Display the Crackify ASCII logo and branding."""
    print(f"""{RED}{BOLD}
 ██████╗██████╗  █████╗  ██████╗██╗  ██╗██╗███████╗██╗   ██╗
██╔════╝██╔══██╗██╔══██╗██╔════╝██║ ██╔╝██║██╔════╝╚██╗ ██╔╝
██║     ██████╔╝███████║██║     █████╔╝ ██║█████╗   ╚████╔╝ 
██║     ██╔══██╗██╔══██║██║     ██╔═██╗ ██║██╔══╝    ╚██╔╝  
╚██████╗██║  ██║██║  ██║╚██████╗██║  ██╗██║██║        ██║   
 ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝╚═╝        ╚═╝   {RESET}
{CYAN}=============================================================={RESET}
{BOLD}{WHITE}              Wireless Security Auditing Suite{RESET}
{CYAN}=============================================================={RESET}
{YELLOW}  Developed By: Abdul Basit    |    Version: 2.0.0 (Auditing){RESET}
{DIM}  Safe, Passive & Authorized Wi-Fi Assessment Framework{RESET}
{CYAN}=============================================================={RESET}
""")


class CrackifyApp:
    """Core Crackify application orchestrating user interactions and modules."""

    def __init__(self):
        self.interface_mgr = InterfaceManager()
        self.scanner = PassiveScanner(output_dir=CAPTURES_DIR / "temp")
        self.capture_analyzer = CaptureAnalyzer()
        self.report_gen = ReportGenerator(reports_dir=REPORTS_DIR)

        self.last_discovered_networks: List[DiscoveredNetwork] = []
        self.last_capture_result: Optional[CaptureAnalysisResult] = None
        self.active_monitor_interface: Optional[str] = None

        # Register signal handlers for clean exit
        signal.signal(signal.SIGINT, self._handle_signal)
        signal.signal(signal.SIGTERM, self._handle_signal)

    def _handle_signal(self, signum, frame):
        print(f"\n\n{YELLOW}[!] Interrupt received. Cleaning up and shutting down...{RESET}")
        logger.info("Application interrupted by signal %s", signum)
        self.cleanup_and_exit()

    def cleanup_and_exit(self):
        """Restore interfaces and perform cleanup before exiting."""
        print(f"{CYAN}[*] Restoring network interfaces...{RESET}")
        self.interface_mgr.restore_all()
        print(f"{CYAN}[*] Cleaning temporary capture artifacts...{RESET}")
        self.scanner.cleanup_scan_files()
        print(f"{GREEN}[✓] Shutdown complete. Stay safe!{RESET}")
        sys.exit(0)

    def print_menu(self):
        """Display the main menu options."""
        print(f"\n{BOLD}{CYAN}--- MAIN MENU ---{RESET}")
        print(f" {BOLD}1.{RESET} Check System Requirements & Dependencies")
        print(f" {BOLD}2.{RESET} Detect Wireless Adapters")
        print(f" {BOLD}3.{RESET} Check Monitor Mode Support & Enable")
        print(f" {BOLD}4.{RESET} Passive Wi-Fi Network Discovery")
        print(f" {BOLD}5.{RESET} Inspect Existing Capture File (Offline)")
        print(f" {BOLD}6.{RESET} Generate Security Audit Report")
        print(f" {BOLD}7.{RESET} View Application Logs")
        print(f" {BOLD}8.{RESET} Restore Network Interface")
        print(f" {BOLD}9.{RESET} Exit")
        print(f"{CYAN}-----------------{RESET}")

    def run(self):
        """Main application execution loop."""
        banner()
        logger.info("Crackify application initialized.")

        # Non-fatal initial root warning
        if not is_root():
            print(f"{YELLOW}[!] Notice: You are currently not running with root/administrator privileges.")
            print(f"    Live hardware operations (monitor mode, packet sniffing) require root:")
            print(f"    sudo python3 crackify.py")
            print(f"    Offline capture inspection and report generation remain available.{RESET}\n")

        while True:
            try:
                self.print_menu()
                choice = input(f"{BOLD}{WHITE}Select an option [1-9]: {RESET}").strip()

                if choice == "1":
                    self.option_system_requirements()
                elif choice == "2":
                    self.option_detect_adapters()
                elif choice == "3":
                    self.option_check_monitor_mode()
                elif choice == "4":
                    self.option_passive_discovery()
                elif choice == "5":
                    self.option_inspect_capture()
                elif choice == "6":
                    self.option_generate_report()
                elif choice == "7":
                    self.option_view_logs()
                elif choice == "8":
                    self.option_restore_interface()
                elif choice == "9":
                    self.cleanup_and_exit()
                else:
                    print(f"{RED}[!] Invalid choice. Please enter a number between 1 and 9.{RESET}")

            except (KeyboardInterrupt, EOFError):
                print(f"\n{YELLOW}[!] Session interrupted by user.{RESET}")
                self.cleanup_and_exit()
            except Exception as exc:
                logger.exception("Unexpected error in main loop: %s", exc)
                print(f"{RED}[!] An error occurred: {exc}{RESET}")

    # =========================================================================
    # OPTION 1: System Requirements & Dependencies
    # =========================================================================
    def option_system_requirements(self):
        print(f"\n{BOLD}{CYAN}=== [1] System Requirements & Diagnostic Check ==={RESET}\n")
        env = get_system_environment()

        print(f"Operating System: {WHITE}{env['os']} ({env['platform']}){RESET}")
        print(f"Kernel Release:   {WHITE}{env['release']}{RESET}")
        print(f"Architecture:     {WHITE}{env['architecture']}{RESET}")
        print(f"Python Version:   {WHITE}{env['python_version']}{RESET}")

        root_status = f"{GREEN}[✓] Root Privileges Granted{RESET}" if is_root() else f"{RED}[✗] Non-Root User (sudo recommended){RESET}"
        print(f"Privileges:       {root_status}")

        print(f"\n{BOLD}Verifying External Tool Dependencies:{RESET}")
        deps = check_dependencies()

        print(f"\n{CYAN}Required Tools:{RESET}")
        for tool, info in deps["required"].items():
            if info["installed"]:
                print(f"  {GREEN}[✓] {tool:<14}{RESET} -> {DIM}{info['path']}{RESET}")
            else:
                print(f"  {RED}[✗] {tool:<14}{RESET} -> {RED}MISSING{RESET}")

        print(f"\n{CYAN}Optional Helper Tools:{RESET}")
        for tool, info in deps["optional"].items():
            if info["installed"]:
                print(f"  {GREEN}[✓] {tool:<14}{RESET} -> {DIM}{info['path']}{RESET}")
            else:
                print(f"  {YELLOW}[-] {tool:<14}{RESET} -> {DIM}Not installed (optional){RESET}")

        if not deps["all_required_present"]:
            print(f"\n{RED}[!] Missing required packages:{RESET} {', '.join(deps['missing_required'])}")
            print(f"{YELLOW}To install all dependencies on Kali/Debian, execute:{RESET}")
            print(f"{WHITE}  sudo apt update && sudo apt install -y aircrack-ng wireless-tools iw pciutils usbutils rfkill{RESET}")

        # Check rfkill blocks
        blocks = check_rfkill_blocks()
        if blocks:
            print(f"\n{RED}[!] RF-KILL Warnings Detected:{RESET}")
            for b in blocks:
                print(f"  - {b}")

        # Process conflicts prompt
        print(f"\n{CYAN}Check for interfering network managers (e.g. wpa_supplicant, NetworkManager)?{RESET}")
        kill_choice = input("Do you wish to check/kill interfering services via airmon-ng? (y/N): ").strip().lower()
        if kill_choice == "y":
            if not is_root():
                print(f"{RED}[!] Process management requires root. Please run with sudo.{RESET}")
            else:
                success, msg = kill_interfering_processes()
                if success:
                    print(f"{GREEN}[✓] {msg}{RESET}")
                else:
                    print(f"{RED}[!] {msg}{RESET}")

    # =========================================================================
    # OPTION 2: Detect Wireless Adapters
    # =========================================================================
    def option_detect_adapters(self) -> List[WirelessAdapter]:
        print(f"\n{BOLD}{CYAN}=== [2] Detecting Wireless Adapters ==={RESET}\n")
        adapters = self.interface_mgr.detect_interfaces()

        if not adapters:
            print(f"{RED}[!] No wireless network interfaces detected.{RESET}")
            print(f"{YELLOW}Check whether your Wi-Fi card/USB dongle is plugged in and drivers are loaded.{RESET}")
            return []

        print(f"{GREEN}[+] Found {len(adapters)} wireless adapter(s):{RESET}\n")
        print(f"{'#':<3} {'Interface':<14} {'PHY':<8} {'Mode':<10} {'MAC Address':<19} {'Driver':<12}")
        print("-" * 70)

        for idx, ad in enumerate(adapters, 1):
            mode_color = GREEN if ad.is_monitor else CYAN
            print(
                f"{idx:<3} {BOLD}{ad.name:<14}{RESET} {ad.phy:<8} "
                f"{mode_color}{ad.mode:<10}{RESET} {ad.mac or 'N/A':<19} {ad.driver or 'N/A':<12}"
            )
        return adapters

    # =========================================================================
    # OPTION 3: Check Monitor Mode Support & Enable
    # =========================================================================
    def option_check_monitor_mode(self):
        print(f"\n{BOLD}{CYAN}=== [3] Check Monitor Mode Support ==={RESET}\n")
        adapters = self.option_detect_adapters()
        if not adapters:
            return

        choice = input(f"\nSelect adapter index to inspect [1-{len(adapters)}] (or 'c' to cancel): ").strip()
        if choice.lower() == "c":
            return

        try:
            idx = int(choice)
            if not (1 <= idx <= len(adapters)):
                print(f"{RED}[!] Selection out of range.{RESET}")
                return
            selected = adapters[idx - 1]
        except ValueError:
            print(f"{RED}[!] Invalid number entered.{RESET}")
            return

        print(f"\nInspecting adapter: {BOLD}{selected.name}{RESET} ({selected.phy})")
        capable = self.interface_mgr.check_monitor_capability(selected.phy or selected.name)

        if capable:
            print(f"{GREEN}[✓] Monitor Mode: SUPPORTED by driver/firmware.{RESET}")
        else:
            print(f"{YELLOW}[?] Monitor Mode capability could not be confirmed via 'iw' info.{RESET}")

        if selected.is_monitor:
            print(f"{GREEN}[✓] Interface '{selected.name}' is ALREADY operating in monitor mode.{RESET}")
            self.active_monitor_interface = selected.name
            return

        enable_choice = input(f"Would you like to activate monitor mode on '{selected.name}'? (y/N): ").strip().lower()
        if enable_choice == "y":
            if not is_root():
                print(f"{RED}[!] Root privileges required to change interface modes. Run with sudo.{RESET}")
                return

            print(f"{CYAN}[*] Switching '{selected.name}' into monitor mode...{RESET}")
            success, mon_iface, msg = self.interface_mgr.enable_monitor_mode(selected.name)
            if success:
                print(f"{GREEN}[✓] {msg}{RESET}")
                self.active_monitor_interface = mon_iface
            else:
                print(f"{RED}[!] {msg}{RESET}")

    # =========================================================================
    # OPTION 4: Passive Wi-Fi Network Discovery
    # =========================================================================
    def option_passive_discovery(self):
        print(f"\n{BOLD}{CYAN}=== [4] Passive Wi-Fi Network Discovery ==={RESET}\n")
        print(f"{DIM}Note: Passive scanning records broadcast beacons and probe responses without transmitting disruptive packets.{RESET}\n")

        # Check / Determine Monitor Interface
        adapters = self.interface_mgr.detect_interfaces()
        monitor_adapters = [a for a in adapters if a.is_monitor]

        monitor_iface = ""
        if monitor_adapters:
            monitor_iface = monitor_adapters[0].name
            print(f"{GREEN}[+] Auto-detected active monitor interface: {BOLD}{monitor_iface}{RESET}")
            custom = input(f"Use this interface? [Y/n] (or enter custom name): ").strip()
            if custom.lower() == "n":
                monitor_iface = input("Enter interface name: ").strip()
            elif custom and custom.lower() != "y":
                monitor_iface = custom
        else:
            print(f"{YELLOW}[!] No interface currently in monitor mode.{RESET}")
            user_input = input("Enter monitor interface name to use (or press Enter to cancel): ").strip()
            if not user_input:
                return
            monitor_iface = user_input

        # Scan Duration
        dur_input = input("Enter scan duration in seconds [default: 15]: ").strip()
        duration = 15
        if dur_input:
            try:
                duration = max(3, int(dur_input))
            except ValueError:
                print(f"{YELLOW}[!] Invalid duration. Defaulting to 15 seconds.{RESET}")

        # Optional Channel
        chan_input = input("Target specific channel? (Press Enter for all channels): ").strip()
        channel = None
        if chan_input:
            try:
                channel = int(chan_input)
            except ValueError:
                channel = None

        print(f"\n{CYAN}[*] Launching passive airodump-ng scanner on '{monitor_iface}' ({duration}s)...{RESET}")

        def progress_tracker(remaining: int, total: int):
            elapsed = total - remaining
            pct = int((elapsed / total) * 100) if total > 0 else 100
            bar = "█" * (pct // 4) + " " * (25 - (pct // 4))
            sys.stdout.write(f"\r{CYAN}[{bar}] {pct}% | Remaining: {remaining}s {RESET}")
            sys.stdout.flush()

        try:
            networks, csv_path = self.scanner.run_passive_scan(
                monitor_interface=monitor_iface,
                duration_seconds=duration,
                channel=channel,
                progress_callback=progress_tracker,
            )
            print("\n")
        except FileNotFoundError as err:
            print(f"\n{RED}[!] Tool error: {err}{RESET}")
            return
        except Exception as exc:
            print(f"\n{RED}[!] Scan failed: {exc}{RESET}")
            return

        if not networks:
            print(f"{YELLOW}[!] No access points recorded during this scan interval.{RESET}")
            return

        self.last_discovered_networks = networks
        self.active_monitor_interface = monitor_iface

        print(f"{GREEN}[✓] Discovered {len(networks)} Access Point(s):{RESET}\n")
        self._display_networks_table(networks)

        # Allow user to inspect a network
        inspect_choice = input("\nSelect network # for detailed audit insight (or press Enter to return): ").strip()
        if inspect_choice.isdigit():
            idx = int(inspect_choice)
            if 1 <= idx <= len(networks):
                self._display_single_network_detail(networks[idx - 1])

    def _display_networks_table(self, networks: List[DiscoveredNetwork]):
        header = f"{'#':<3} {'ESSID':<24} {'BSSID':<18} {'CH':<4} {'ENC':<8} {'CIPHER':<7} {'AUTH':<6} {'PWR':<5} {'RISK':<10}"
        print(f"{BOLD}{header}{RESET}")
        print("-" * len(header))

        for idx, n in enumerate(networks, 1):
            rating = n.security_rating
            if rating == "CRITICAL":
                color = RED
            elif rating in ("HIGH", "MEDIUM-HIGH"):
                color = MAGENTA
            elif rating == "MEDIUM":
                color = YELLOW
            elif rating == "LOW":
                color = GREEN
            else:
                color = WHITE

            print(
                f"{idx:<3} {n.essid[:22]:<24} {n.bssid:<18} {n.channel:<4} "
                f"{n.encryption:<8} {n.cipher:<7} {n.auth:<6} {n.power:<5} {color}{rating:<10}{RESET}"
            )

    def _display_single_network_detail(self, net: DiscoveredNetwork):
        print(f"\n{BOLD}{CYAN}=== Target Details: {net.essid} ==={RESET}")
        print(f"BSSID:           {WHITE}{net.bssid}{RESET}")
        print(f"ESSID:           {WHITE}{net.essid} {'(Hidden)' if net.is_hidden else ''}{RESET}")
        print(f"Channel:         {WHITE}{net.channel}{RESET}")
        print(f"Signal Power:    {WHITE}{net.power} dBm{RESET}")
        print(f"Encryption:      {WHITE}{net.encryption}{RESET}")
        print(f"Cipher:          {WHITE}{net.cipher}{RESET}")
        print(f"Authentication:  {WHITE}{net.auth}{RESET}")
        print(f"Beacons Seen:    {WHITE}{net.beacons}{RESET}")
        print(f"Data IVs:        {WHITE}{net.data_iv}{RESET}")
        print(f"Security Rating: {BOLD}{net.security_rating}{RESET}")
        print("-" * 40)

    # =========================================================================
    # OPTION 5: Inspect Existing Capture File (Offline)
    # =========================================================================
    def option_inspect_capture(self):
        print(f"\n{BOLD}{CYAN}=== [5] Inspect Existing Capture File (Offline) ==={RESET}\n")
        print(f"{DIM}Inspect standard .cap / .pcap / .pcapng files for valid formats, frame counts, and handshakes without cracking.{RESET}\n")

        filepath_str = input("Enter path to capture file: ").strip().strip("'\"")
        if not filepath_str:
            print(f"{YELLOW}[!] No path provided.{RESET}")
            return

        cap_path = Path(filepath_str).expanduser().resolve()
        print(f"\n{CYAN}[*] Validating and analyzing: {cap_path.name}...{RESET}")

        result = self.capture_analyzer.analyze_capture(cap_path)
        self.last_capture_result = result

        if not result.is_valid:
            print(f"{RED}[!] Validation Failed: {result.error_message}{RESET}")
            return

        print(f"{GREEN}[✓] Capture Validation Successful!{RESET}")
        print(f"File Path:       {WHITE}{result.filepath}{RESET}")
        print(f"File Format:     {GREEN}{result.file_type}{RESET}")
        print(f"File Size:       {WHITE}{result.file_size_bytes} bytes{RESET}")
        print(f"Total Frames:    {WHITE}{result.total_packets}{RESET}")
        print(f"Link Layer:      {WHITE}{result.link_type}{RESET}")

        handshake_label = f"{GREEN}YES (EAPOL Handshake Frames Detected){RESET}" if result.has_handshake else f"{YELLOW}NO{RESET}"
        pmkid_label = f"{GREEN}YES (PMKID Frame Present){RESET}" if result.has_pmkid else f"{YELLOW}NO{RESET}"

        print(f"Handshake Present: {handshake_label}")
        print(f"PMKID Present:     {pmkid_label}")

        if result.targets:
            print(f"\n{BOLD}Captured Access Points in File:{RESET}")
            print(f"{'#':<3} {'BSSID':<19} {'ESSID':<24} {'Handshake / Encryption Status'}")
            print("-" * 65)
            for t in result.targets:
                hs_color = GREEN if t.has_handshake else WHITE
                print(f"{t.index:<3} {t.bssid:<19} {t.essid[:22]:<24} {hs_color}{t.handshake_status}{RESET}")

    # =========================================================================
    # OPTION 6: Generate Security Audit Report
    # =========================================================================
    def option_generate_report(self):
        print(f"\n{BOLD}{CYAN}=== [6] Generate Security Audit Report ==={RESET}\n")

        if not self.last_discovered_networks and not self.last_capture_result:
            print(f"{YELLOW}[!] No live scan results or capture analysis available in this session.{RESET}")
            gen_empty = input("Generate an empty baseline report template anyway? (y/N): ").strip().lower()
            if gen_empty != "y":
                return

        auditor = input("Enter Auditor / Security Engineer Name [Abdul Basit]: ").strip()
        if not auditor:
            auditor = "Abdul Basit"

        scope = input("Enter Scope / Facility Description [Authorized Lab Assessment]: ").strip()
        if not scope:
            scope = "Authorized Lab Assessment"

        print(f"\n{CYAN}[*] Compiling audit report...{RESET}")
        md_file, json_file = self.report_gen.generate_audit_report(
            networks=self.last_discovered_networks,
            capture_result=self.last_capture_result,
            auditor_name=auditor,
            scope_description=scope,
        )

        print(f"{GREEN}[✓] Reports successfully generated!{RESET}")
        print(f"  - Markdown Report: {WHITE}{md_file}{RESET}")
        print(f"  - JSON Report:     {WHITE}{json_file}{RESET}")

    # =========================================================================
    # OPTION 7: View Application Logs
    # =========================================================================
    def option_view_logs(self):
        print(f"\n{BOLD}{CYAN}=== [7] Application Logs ==={RESET}\n")
        if not log_file.exists():
            print(f"{YELLOW}[!] Log file does not exist yet.{RESET}")
            return

        try:
            lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
            last_lines = lines[-40:] if len(lines) > 40 else lines
            print(f"{DIM}Displaying last {len(last_lines)} log entries from {log_file}:{RESET}\n")
            for line in last_lines:
                if "[ERROR]" in line:
                    print(f"{RED}{line}{RESET}")
                elif "[WARNING]" in line:
                    print(f"{YELLOW}{line}{RESET}")
                elif "[INFO]" in line:
                    print(f"{WHITE}{line}{RESET}")
                else:
                    print(f"{DIM}{line}{RESET}")
        except Exception as exc:
            print(f"{RED}[!] Failed to read log file: {exc}{RESET}")

    # =========================================================================
    # OPTION 8: Restore Network Interface
    # =========================================================================
    def option_restore_interface(self):
        print(f"\n{BOLD}{CYAN}=== [8] Restore Network Interface ==={RESET}\n")
        adapters = self.interface_mgr.detect_interfaces()
        monitor_adapters = [a for a in adapters if a.is_monitor]

        if not monitor_adapters:
            print(f"{GREEN}[✓] No active monitor interfaces currently detected.{RESET}")
        else:
            print(f"Active monitor interfaces found:")
            for idx, a in enumerate(monitor_adapters, 1):
                print(f"  {idx}. {a.name} ({a.phy})")

            for a in monitor_adapters:
                print(f"{CYAN}[*] Restoring '{a.name}' to managed mode...{RESET}")
                success, msg = self.interface_mgr.disable_monitor_mode(a.name)
                if success:
                    print(f"{GREEN}[✓] {msg}{RESET}")
                else:
                    print(f"{RED}[!] {msg}{RESET}")

        print(f"\n{CYAN}Do you want to restart NetworkManager service to resume standard Wi-Fi connectivity?{RESET}")
        restart = input("Restart NetworkManager? (y/N): ").strip().lower()
        if restart == "y":
            if not is_root():
                print(f"{RED}[!] Root privileges required to restart system services.{RESET}")
            else:
                try:
                    import subprocess
                    subprocess.run(["systemctl", "restart", "NetworkManager"], check=True, timeout=10)
                    print(f"{GREEN}[✓] NetworkManager restarted successfully.{RESET}")
                except Exception as exc:
                    print(f"{RED}[!] Failed to restart NetworkManager: {exc}{RESET}")


def main():
    """Main entrypoint for Crackify."""
    app = CrackifyApp()
    app.run()


if __name__ == "__main__":
    main()

"""Security audit report generation module for Crackify.
Produces structured Markdown and JSON reports detailing wireless network findings,
vulnerabilities, compliance risks, and remediation advice.
Developed By: Abdul Basit
"""

import datetime
import json
import logging
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from modules.capture_analyzer import CaptureAnalysisResult
from modules.scanner import DiscoveredNetwork

logger = logging.getLogger("crackify.report_generator")


class ReportGenerator:
    """Generates structured Markdown and JSON audit reports."""

    def __init__(self, reports_dir: Optional[Path] = None):
        self.reports_dir = reports_dir or (Path(__file__).resolve().parent.parent / "reports")
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def generate_audit_report(
        self,
        networks: List[DiscoveredNetwork],
        capture_result: Optional[CaptureAnalysisResult] = None,
        auditor_name: str = "Abdul Basit",
        scope_description: str = "Authorized Lab Wireless Security Assessment",
    ) -> Tuple[Path, Path]:
        """Generate both Markdown and JSON audit reports.

        Args:
            networks: List of DiscoveredNetwork items from passive scanning.
            capture_result: Optional CaptureAnalysisResult from capture inspection.
            auditor_name: Name of the auditor / operator.
            scope_description: Description of the assessed environment.

        Returns:
            tuple: (markdown_filepath: Path, json_filepath: Path)
        """
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        iso_time = datetime.datetime.now().isoformat()

        md_path = self.reports_dir / f"audit_report_{timestamp}.md"
        json_path = self.reports_dir / f"audit_report_{timestamp}.json"

        # 1. Generate JSON Data Structure
        report_data = {
            "metadata": {
                "tool": "Crackify - Wireless Security Auditing Suite",
                "version": "2.0.0",
                "developer": "Abdul Basit",
                "auditor": auditor_name,
                "scope": scope_description,
                "generated_at": iso_time,
                "disclaimer": "This audit was conducted strictly using passive monitoring in an authorized lab environment.",
            },
            "summary": {
                "total_networks_discovered": len(networks),
                "risk_distribution": self._calculate_risk_distribution(networks),
            },
            "networks": [
                {
                    "bssid": n.bssid,
                    "essid": n.essid,
                    "channel": n.channel,
                    "encryption": n.encryption,
                    "cipher": n.cipher,
                    "authentication": n.auth,
                    "power_dbm": n.power,
                    "beacons": n.beacons,
                    "data_iv": n.data_iv,
                    "is_hidden": n.is_hidden,
                    "security_rating": n.security_rating,
                }
                for n in networks
            ],
            "capture_analysis": None,
            "remediation_recommendations": self._generate_recommendations(networks),
        }

        if capture_result:
            report_data["capture_analysis"] = {
                "filepath": str(capture_result.filepath),
                "file_type": capture_result.file_type,
                "file_size_bytes": capture_result.file_size_bytes,
                "total_packets": capture_result.total_packets,
                "link_type": capture_result.link_type,
                "has_handshake": capture_result.has_handshake,
                "has_pmkid": capture_result.has_pmkid,
                "targets": [
                    {
                        "bssid": t.bssid,
                        "essid": t.essid,
                        "encryption": t.encryption,
                        "handshake_status": t.handshake_status,
                        "has_handshake": t.has_handshake,
                        "has_pmkid": t.has_pmkid,
                    }
                    for t in capture_result.targets
                ],
            }

        # Save JSON Report
        try:
            json_path.write_text(json.dumps(report_data, indent=2), encoding="utf-8")
            logger.info("JSON audit report saved to %s", json_path)
        except Exception as exc:
            logger.error("Failed to write JSON report: %s", exc)

        # 2. Generate Markdown Report
        md_content = self._build_markdown(report_data)
        try:
            md_path.write_text(md_content, encoding="utf-8")
            logger.info("Markdown audit report saved to %s", md_path)
        except Exception as exc:
            logger.error("Failed to write Markdown report: %s", exc)

        return md_path, json_path

    def _calculate_risk_distribution(self, networks: List[DiscoveredNetwork]) -> Dict[str, int]:
        dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM-HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
        for n in networks:
            rating = n.security_rating
            dist[rating] = dist.get(rating, 0) + 1
        return dist

    def _build_markdown(self, data: Dict) -> str:
        meta = data["metadata"]
        summary = data["summary"]
        networks = data["networks"]
        capture = data["capture_analysis"]
        recommendations = data["remediation_recommendations"]

        lines = [
            f"# {meta['tool']} – Wireless Security Audit Report",
            f"**Developer / Author:** {meta['developer']}  ",
            f"**Date:** {meta['generated_at']}  ",
            f"**Assessed Scope:** {meta['scope']}  ",
            f"**Auditor:** {meta['auditor']}  ",
            "",
            "---",
            "",
            "## 1. Executive Summary & Assessment Scope",
            "",
            "This report documents the security posture of detected wireless networks based on non-disruptive, passive 802.11 monitoring and offline packet analysis.",
            "",
            "> **Authorized Testing Notice:**",
            f"> {meta['disclaimer']}",
            "",
            "### Risk Posture Breakdown",
            "",
            f"- **Total Networks Assessed:** {summary['total_networks_discovered']}",
            f"- **Critical Risk (Open / No Encryption):** {summary['risk_distribution'].get('CRITICAL', 0)}",
            f"- **High Risk (WEP / WPA-TKIP):** {summary['risk_distribution'].get('HIGH', 0)}",
            f"- **Medium Risk (WPA2-PSK):** {summary['risk_distribution'].get('MEDIUM', 0)}",
            f"- **Low Risk (WPA3-SAE):** {summary['risk_distribution'].get('LOW', 0)}",
            "",
            "---",
            "",
            "## 2. Discovered Wireless Networks",
            "",
            "| # | ESSID | BSSID | Channel | Encryption | Cipher | Auth | Power (dBm) | Security Rating |",
            "|---|---|---|---|---|---|---|---|---|",
        ]

        if not networks:
            lines.append("| - | *No networks logged during scan* | - | - | - | - | - | - | - |")
        else:
            for idx, net in enumerate(networks, 1):
                lines.append(
                    f"| {idx} | `{net['essid']}` | `{net['bssid']}` | {net['channel']} | "
                    f"{net['encryption']} | {net['cipher']} | {net['authentication']} | "
                    f"{net['power_dbm']} | **{net['security_rating']}** |"
                )

        lines.extend([
            "",
            "---",
            "",
            "## 3. Offline Capture File Analysis",
            "",
        ])

        if not capture:
            lines.append("*No offline capture file was attached to this audit session.*")
        else:
            lines.extend([
                f"- **Capture File:** `{capture['filepath']}`",
                f"- **Format:** {capture['file_type']} ({capture['file_size_bytes']} bytes)",
                f"- **Link Layer Type:** {capture['link_type']}",
                f"- **Total Frames Recorded:** {capture['total_packets']}",
                f"- **Handshake Detected:** {'YES (Potential vulnerability to offline dictionary analysis)' if capture['has_handshake'] else 'NO'}",
                f"- **PMKID Detected:** {'YES' if capture['has_pmkid'] else 'NO'}",
                "",
                "### Inspected Capture Targets",
                "",
                "| BSSID | ESSID | Encryption Status | Handshake / PMKID Status |",
                "|---|---|---|---|",
            ])
            for t in capture["targets"]:
                lines.append(
                    f"| `{t['bssid']}` | `{t['essid']}` | {t['encryption']} | {t['handshake_status']} |"
                )

        lines.extend([
            "",
            "---",
            "",
            "## 4. Remediation & Hardening Recommendations",
            "",
        ])

        for rec in recommendations:
            lines.append(f"### {rec['title']} (`{rec['severity']}`)")
            lines.append(f"**Observed Issue:** {rec['description']}")
            lines.append(f"**Action Required:** {rec['remediation']}")
            lines.append("")

        lines.extend([
            "---",
            "",
            "## 5. Security & Legal Disclaimer",
            "",
            "This report and Crackify tooling are intended solely for authorized academic, lab, and organizational vulnerability assessments.",
            "Conducting wireless audits or packet captures against third-party wireless infrastructure without explicit, written authorization is strictly prohibited by law.",
            "",
            "*Report compiled with Crackify v2.0 – Developed by Abdul Basit*",
        ])

        return "\n".join(lines)

    def _generate_recommendations(self, networks: List[DiscoveredNetwork]) -> List[Dict[str, str]]:
        recs = []
        has_open = any(n.security_rating == "CRITICAL" for n in networks)
        has_wep = any("WEP" in n.encryption.upper() for n in networks)
        has_wpa = any("WPA" in n.encryption.upper() and "WPA2" not in n.encryption.upper() for n in networks)
        has_wpa2 = any("WPA2" in n.encryption.upper() for n in networks)

        if has_open:
            recs.append({
                "title": "Eliminate Unencrypted / Open Wireless Networks",
                "severity": "CRITICAL",
                "description": "One or more access points are operating without 802.11 encryption (Open). All transmitted payload data, DNS requests, and unencrypted credentials can be passively intercepted by nearby eavesdroppers.",
                "remediation": "Enable WPA3-Personal (SAE) or WPA2-Enterprise with 802.1X authentication. If public guest access is required, deploy Opportunistic Wireless Encryption (OWE / Enhanced Open) and isolate client traffic via guest VLAN segmentation.",
            })

        if has_wep:
            recs.append({
                "title": "Decommission Deprecated WEP Encryption",
                "severity": "HIGH",
                "description": "WEP utilizes the RC4 cipher with short 24-bit Initialization Vectors (IVs), making key recovery mathematically trivial within minutes of traffic capture.",
                "remediation": "Immediately upgrade access points to WPA3 or WPA2-AES (CCMP). Retire legacy hardware that does not support modern encryption suites.",
            })

        if has_wpa:
            recs.append({
                "title": "Disable WPA1 and TKIP Ciphers",
                "severity": "HIGH",
                "description": "TKIP has known cryptographic weaknesses (Michael integrity algorithm flaws) and caps throughput below 802.11n/ac/ax rates.",
                "remediation": "Disable TKIP in router configurations and enforce AES-CCMP or GCMP exclusively.",
            })

        if has_wpa2:
            recs.append({
                "title": "Enforce Robust Passphrases and Transition to WPA3",
                "severity": "MEDIUM",
                "description": "Standard WPA2-PSK relies on a 4-way EAPOL handshake that is susceptible to offline dictionary and brute-force attacks if captured.",
                "remediation": "Enforce high-entropy pre-shared keys of at least 16-20 alphanumeric and symbol characters. Enable 802.11w Protected Management Frames (PMF) and plan migration to WPA3-Personal (SAE), which is immune to offline dictionary attacks.",
            })

        # General recommendation
        recs.append({
            "title": "Disable Wi-Fi Protected Setup (WPS)",
            "severity": "MEDIUM",
            "description": "WPS PIN authentication is susceptible to offline and online PIN brute-force attacks (e.g. Reaver/Pixie Dust).",
            "remediation": "Disable WPS in the access point management firmware completely.",
        })

        return recs

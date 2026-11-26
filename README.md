# Crackify

A wireless security assessment utility developed in Python.
Author: Abdul Basit

## Description

Crackify provides an interface for inspecting 802.11 network posture and verifying wireless adapter features. It relies on passive observation and offline traffic analysis.

## Key Capabilities

- Detection of wireless network cards and driver information
- Inspection of monitor mode capability using standard Linux utilities
- Passive network scanning via airodump-ng without packet transmission
- Offline validation of pcap capture files and handshake presence
- Automated report generation in Markdown and JSON formats
- Automatic network interface cleanup on termination

## Directory Layout

- `crackify.py`: Terminal interface and main control loop
- `modules/system_check.py`: Tool and environment verification
- `modules/wireless.py`: Interface querying and mode switching
- `modules/scanner.py`: Passive beacon capture and CSV parsing
- `modules/capture_analyzer.py`: File format and header validation
- `modules/report_generator.py`: Audit report synthesis
- `tests/`: Automated unit tests

## Requirements

Linux platform with administrative privileges for live hardware tasks.
Dependencies:
- python3
- aircrack-ng suite
- iw
- iproute2

## Installation & Execution

```bash
sudo apt update
sudo apt install -y aircrack-ng iw iproute2
sudo python3 crackify.py
```

## Testing

```bash
python3 -m unittest discover -s tests -v
```

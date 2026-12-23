<h1 align="center">Wif-G</h1>

<p align="center">
  Finds out whether your PC, Wi-Fi, router, provider or DNS is at fault, and tells you how to fix it.
</p>

<p align="center">
  <a href="https://u-c4n.github.io/Wif-G/"><picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.webp">
    <img src="docs/images/hero-light.webp" width="100%" alt="Animation: packets travel from a PC over Wi-Fi, router, provider and DNS to the web. When the Wi-Fi breaks, the packets fall and Wif-G reports a weak Wi-Fi signal. When DNS breaks, it names the DNS server.">
  </picture></a>
</p>

<p align="center">
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/Python-3.11%2B-1667d9" alt="Python 3.11 or newer"></a>
  <img src="https://img.shields.io/badge/Windows%2010%2F11-and%20Linux-1667d9" alt="Windows 10/11 and Linux">
  <img src="https://img.shields.io/badge/languages-11-1667d9" alt="11 languages">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-1667d9" alt="MIT license"></a>
</p>

The picture is a [three.js](https://threejs.org) scene. [Open the live version](https://u-c4n.github.io/Wif-G/) to break the parts yourself.

## Start

**Windows:** double-click `start.bat`. The first start sets everything up in a `.venv` folder, later starts open the menu right away. You need [Python 3.11 or newer](https://www.python.org/downloads/).

```bash
git clone https://github.com/U-C4N/Wif-G.git
cd Wif-G
start.bat
```

**Linux:**

```bash
git clone https://github.com/U-C4N/Wif-G.git
cd Wif-G
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python main.py -i
```

The fault finder, speed options, drivers and repair tools need Windows. Everything else runs on both.

## Find the fault

Wif-G checks the adapter, router, line, DNS, web access, proxy, IPv6 and Wi-Fi one after another, and reads the last 7 days of the Windows network log. Then it names the faulty part and the fix.

![The fault finder lists ten checks and concludes: connected, but Wi-Fi quality is low](docs/images/diagnosis.png)

## Measure the real speed

The speed test counts only data that crossed the line. A download counts when it arrives, an upload when the server confirms it. Each direction runs for 10 seconds; the first 3 are left out because connections start slowly. The test uses Cloudflare and moves to a public [LibreSpeed](https://github.com/librespeed/speedtest) server when Cloudflare refuses.

![The speed test shows download, upload, idle latency and latency under load](docs/images/speed.png)

## Share a report

Reports come as HTML, PDF or JSON. The HTML file needs no internet connection, adapts to phones and dark mode, and runs no scripts.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.png">
  <img src="docs/images/report-light.png" alt="The report shows the way from this PC to the internet, the measured speed and what needs attention">
</picture>

<sub>The screens above show sample data.</sub>

## What is in the menu

Open the menu with `start.bat` or `python main.py -i`. Add `--open` and a name to start on one screen.

| Screen | What it does | Name |
|---|---|---|
| Find network faults | Names the faulty part and the fix | `diagnose` |
| Speed test | Download, upload, and latency on an idle and a busy line | `speedtest` |
| Speed options | Measures DNS servers, packet size, Wi-Fi and TCP settings, and recommends only what would help. Nothing changes until you tick it, and every change can be undone | `speed` |
| Drivers and updates | Installed network drivers, faulty devices, and driver updates waiting in Windows Update | `drivers` |
| Security scan | Open ports, DNS, ARP spoofing, fake access points, file sharing and remote desktop settings, suspicious connections | `security` |
| Repair tools | Clears the DNS cache, renews the IP address, resets Winsock or TCP/IP | `repair` |
| Reports and history | Saves reports and compares scans | `report` |
| Language | English, Turkish, German, Spanish, French, Italian, Dutch, Polish, Portuguese, Russian, Chinese | `language` |

## Command line

```bash
python main.py                           # Full scan
python main.py --scan-only diagnose      # One scan: network, dns, ports, performance, security,
                                         # and on Windows: diagnose, drivers, speed
python main.py --export html             # Report as html, pdf or json
python main.py --export-dir ./reports    # Where reports go
python main.py --save                    # Keep this scan in the history
python main.py --history                 # Show saved scans
python main.py --compare                 # Compare with the last saved scan
python main.py --config custom.yaml      # Use your own settings
python main.py --lang tr                 # en, tr, de, es, fr, it, nl, pl, pt, ru, zh
python main.py --verbose                 # Details for troubleshooting
```

`python main.py --help` lists every option.

## Settings

Copy `config.example.yaml`, change what you need and pass it with `--config`:

```yaml
performance:
  bandwidth_duration: 10    # Seconds for download and for upload

dns_analyzer:
  preferred_dns:            # Also tested by the speed options
    - 1.1.1.1
    - 8.8.8.8

security:
  signal_weak_dbm: -70      # From here on the signal counts as weak
```

The language comes from `--lang`, then the `WIFG_LANG` environment variable, then your choice in the menu, then English.

## Administrator rights and privacy

Scans, the fault finder and the speed test run as a normal user. Wif-G asks for administrator rights only when you change a setting or start a repair that needs them.

Before you share a report or a screenshot, remove public IP addresses, MAC addresses and network names you want to keep private. Addresses such as `192.168.x.x` are harmless.

## How it is built

```mermaid
flowchart LR
    start[start.bat or main.py] --> menu[Menu and command line]
    menu --> engine[Engine]
    engine --> faults[Fault finder]
    engine --> speed[Speed test and options]
    engine --> security[Security checks]
    engine --> drivers[Drivers and repairs]
    faults --> findings[Findings with a fix]
    speed --> findings
    security --> findings
    drivers --> findings
    findings --> screen[Terminal]
    findings --> report[HTML, PDF, JSON]
    findings --> history[(Scan history)]
```

<details>
<summary>All modules in <code>src/network_analyzer</code></summary>

| Module | Purpose |
|---|---|
| `app.py` | Runs the scans and collects the results |
| `tui.py`, `cli.py` | Menu; tables, panels and live views |
| `diagnostics.py`, `findings.py` | Fault finder and its conclusion; common result type |
| `event_log.py` | Network faults recorded by Windows |
| `speedtest.py` | Download, upload and latency under load |
| `speed_optimizer.py` | Measured, verified and reversible speed options |
| `driver_checker.py` | Installed drivers, faulty devices, pending updates |
| `repair.py` | DNS cache, IP renewal, Winsock and TCP/IP reset |
| `snapshot.py`, `wlan.py`, `icmp.py`, `system.py` | Windows configuration, Wi-Fi API, ping, PowerShell |
| `network_scanner.py` | Interfaces, gateway, Wi-Fi details, connections per program |
| `port_scanner.py` | Port scan with risk levels |
| `dns_analyzer.py` | DNS servers, response times, providers |
| `performance_tester.py` | Latency, jitter, packet loss, route |
| `security_analyzer.py` | Security score and issues |
| `arp_analyzer.py`, `evil_twin_detector.py` | ARP spoofing and fake access points |
| `hardening_checker.py` | File sharing (SMB) and remote desktop (RDP) settings |
| `wifi_manager.py`, `channel_analyzer.py` | Saved Wi-Fi profiles; channel congestion |
| `bandwidth_monitor.py` | Data use per program |
| `optimizer.py` | DNS and TCP tuning on Linux |
| `report_content.py`, `report_html.py`, `report_pdf.py`, `report_exporter.py` | What a report says, how it looks, how it is saved |
| `i18n.py`, `locales/` | Languages, one JSON file each |
| `config.py`, `database.py`, `history.py` | Settings and scan history |

</details>

## Development

```bash
pip install -r requirements-dev.txt
python -m pytest tests/
```

The tests never touch the real network or system settings. See [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull request and [CHANGELOG.md](CHANGELOG.md) for what changed.

Planned: macOS support, a web dashboard, scheduled scans, email alerts, anomaly detection, VPN analysis.

## Use it responsibly

Scan only networks you own or have permission to test. Port scans can trigger security alerts, and some providers flag them. The authors accept no liability for misuse.

## License

[MIT](LICENSE), by [U-C4N](https://github.com/U-C4N). Built with [Rich](https://github.com/Textualize/rich), [Questionary](https://github.com/tmbo/questionary), [ReportLab](https://www.reportlab.com), [psutil](https://github.com/giampaolo/psutil) and [three.js](https://threejs.org).

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned
- Windows support with PowerShell integration
- macOS support
- Web dashboard
- Export reports (JSON, CSV, PDF)
- IPv6 support

## [2.1.0] - 2026-12-22

### Added
- `start.bat`: sets itself up on the first start and opens the menu
- Fault finder that names the faulty part (PC, Wi-Fi, router, line, DNS) and reads the Windows network logs
- Driver check through Windows Update, plus faulty devices and old network drivers
- Reversible speed options with measurement and verification; repair tools
- Speed test with upload and latency under load
- Interface in 11 languages: English (default), Turkish, German, Spanish, French, Italian, Dutch, Polish, Portuguese, Russian and Chinese; chosen in the menu or with `--lang`
- `--open`, and the scans `diagnose`, `drivers` and `speed`
- Interactive three.js scene in `docs/`, also shown in the README

### Changed
- New HTML and PDF report that shows the way from this PC to the internet, the measured speed and what needs attention first
- Creating a report from the menu offers to run the checks it would lack, including the speed test
- New `rich` interface; the menu no longer needs administrator rights to start
- On Windows, the Nagle, ECN and timestamp tweaks are no longer offered; measured speed options replace them
- `netifaces` (unmaintained, needs a compiler) and `colorama` are no longer required

### Fixed
- The app did not start without `netifaces`
- A virtual adapter (WSL, Hyper-V) was shown as the local IP address
- SMBv1 was reported as enabled on Windows versions that no longer have its registry value
- The speed test showed 0 Mbps when its only server was down
- The download test failed for up to an hour once Cloudflare's data quota was used up (HTTP 429); spare servers now take over
- Upload speed counted data that had only reached the send buffer, or that the server rejected (HTTP 413); now only confirmed data counts
- Download and upload speed included the slow start of the connections; each direction now runs 10 seconds and leaves out the first 3
- A speed test run from the menu never reached the report
- The security scan in the menu ignored latency, jitter and packet loss
- Traceroute showed invented hops
- Normal programs were flagged as suspicious; valid signatures now count
- DNS problems lowered the security score twice; security thresholds in the configuration were ignored
- `--compare` compared the two last saved scans instead of the current one
- DNS changes were reported as successful even when Windows refused them
- Network names could inject HTML into reports; Turkish letters were missing in PDF reports
- Localized Windows output (interface names, ARP table, signal) was misread
- Database connections were left open
- The test suite could change DNS, TCP and registry settings of the PC it ran on

## [2.0.0] - 2026-02-07

### Added
- Terminal interface with tables, panels and progress bars, and an interactive menu (`--interactive`)
- PDF reports (`--export pdf`)
- ARP spoofing detection
- Evil Twin detection: rogue access points with the same network name
- Connections per process and bandwidth per process
- SMB and RDP hardening check
- Wi-Fi profile manager and channel analyzer
- Windows TCP/IP tuning and MTU optimization

## [1.0.0] - 2025-01-28

### Added
- Initial release
- Network scanner with WiFi detection
- Port scanner with 200 concurrent threads
- DNS analyzer with public resolver detection
- Performance testing suite (latency, jitter, packet loss, bandwidth)
- Security analyzer with 0-100 scoring system
- Network optimizer with automatic DNS switching
- Colorful CLI interface
- Async operations for better performance
- Comprehensive documentation

### Features

#### Network Scanner
- WiFi SSID and signal strength detection
- Network interface enumeration
- Gateway detection
- Real-time network statistics
- Active connection monitoring

#### Port Scanner
- 47 common ports coverage
- Risk level classification (Critical/High/Medium/Low)
- Dangerous port detection (Telnet, SMB, RDP, etc.)
- Service identification
- Concurrent scanning (200 threads)

#### DNS Analyzer
- Current DNS server detection
- Response time measurement
- Public vs ISP DNS identification
- Security warnings
- Smart recommendations

#### Performance Tester
- Multi-target latency testing
- Jitter analysis (20 samples)
- Packet loss detection (50 probes)
- Bandwidth estimation
- Async/await implementation

#### Security Analyzer
- Comprehensive security scoring (0-100)
- Multi-category risk assessment
- Port security analysis
- DNS security checks
- Network health monitoring
- Actionable recommendations

#### Network Optimizer
- Automatic DNS optimization
- TCP buffer optimization
- DNS cache clearing
- Root/non-root support
- Manual recommendation system

### Technical
- Python 3.11+ support
- Cross-platform support (Linux focus)
- Modular architecture
- Clean code structure
- Comprehensive error handling

### Documentation
- Detailed README with examples
- Architecture diagram (Mermaid)
- Module documentation
- Contributing guidelines
- MIT License

## [0.1.0] - 2025-01-15

### Added
- Project initialization
- Basic structure
- Core modules skeleton

---

## Version History

- **1.0.0**: Initial stable release with full feature set
- **0.1.0**: Project foundation

## Links

- [Homepage](https://github.com/U-C4N/Wif-G)
- [Issue Tracker](https://github.com/U-C4N/Wif-G/issues)
- [Releases](https://github.com/U-C4N/Wif-G/releases)

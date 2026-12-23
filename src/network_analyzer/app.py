import asyncio
import logging
from dataclasses import asdict
from typing import Any, Dict, List, Optional

from .network_scanner import NetworkScanner
from .port_scanner import PortScanner
from .dns_analyzer import DNSAnalyzer
from .performance_tester import BandwidthResult, PerformanceTests
from .security_analyzer import SecurityAnalyzer
from .optimizer import NetworkOptimizer
from .config import load_config, get_nested
from .report_exporter import ReportExporter
from .history import ScanHistory
from .arp_analyzer import ArpAnalyzer
from .hardening_checker import HardeningChecker
from .speedtest import SpeedResult

logger = logging.getLogger(__name__)


class AnalysisResults:
    """Holds all scan results for the current analysis session."""
    def __init__(self):
        self.network: Optional[Dict[str, Any]] = None
        self.dns: Optional[Dict[str, Any]] = None
        self.performance: Optional[Dict[str, Any]] = None
        self.ports: Optional[Dict[str, Any]] = None
        self.security: Optional[Dict[str, Any]] = None
        self.optimization_plan: Optional[List[Dict]] = None
        self.manual_recommendations: Optional[List[Dict]] = None
        self.diagnostics: Optional[List[Dict]] = None
        self.speed_options: Optional[List[Dict]] = None


class NetworkAnalyzerEngine:
    """Core business logic - no UI code."""

    _REPORT_KEYS = ('diagnostics', 'network', 'dns', 'ports', 'performance', 'security', 'speed_options')

    def __init__(self, config: Optional[Dict] = None):
        self._config = config or load_config()
        self._network_scanner = NetworkScanner()
        self._port_scanner = PortScanner(
            timeout=get_nested(self._config, 'port_scanner', 'timeout', default=1.0)
        )
        self._port_scanner.MAX_WORKERS = get_nested(
            self._config, 'port_scanner', 'max_workers', default=50
        )
        self._dns_analyzer = DNSAnalyzer(
            timeout=get_nested(self._config, 'dns_analyzer', 'timeout', default=2.0)
        )
        self._performance_tester: Optional[PerformanceTests] = None
        self._performance_results: Optional[Dict] = None
        self._security_analyzer: Optional[SecurityAnalyzer] = None
        self._optimizer: Optional[NetworkOptimizer] = None
        self._results = AnalysisResults()

    @property
    def results(self) -> AnalysisResults:
        return self._results

    @property
    def network_scanner(self) -> NetworkScanner:
        return self._network_scanner

    @property
    def port_scanner(self) -> PortScanner:
        return self._port_scanner

    @property
    def dns_analyzer(self) -> DNSAnalyzer:
        return self._dns_analyzer

    @property
    def security_analyzer(self) -> Optional[SecurityAnalyzer]:
        return self._security_analyzer

    @property
    def optimizer(self) -> Optional[NetworkOptimizer]:
        return self._optimizer

    def forget_translated_results(self) -> None:
        """Drop results made of sentences, after the language changed."""
        self._results.dns = self._results.diagnostics = None
        self._results.security = self._results.speed_options = None

    def scan_network(self) -> Dict[str, Any]:
        self._network_scanner.scan()
        stats = self._network_scanner.get_network_stats()

        result = {
            'ssid': self._network_scanner.ssid,
            'signal_strength': self._network_scanner.signal_strength,
            'local_ip': self._network_scanner.local_ip,
            'gateway': self._network_scanner.gateway,
            'interfaces': self._network_scanner.interfaces,
            'stats': stats,
        }
        self._results.network = result
        return result

    def scan_dns(self) -> Dict[str, Any]:
        self._dns_analyzer.analyze()

        servers = []
        for dns in self._dns_analyzer.current_dns:
            servers.append({
                'ip': dns.ip,
                'provider': dns.provider,
                'response_time': dns.response_time,
                'is_public_resolver': dns.is_public_resolver,
            })

        result = {
            'servers': servers,
            'warnings': self._dns_analyzer.dns_warnings,
        }
        self._results.dns = result
        return result

    def record_speed(self, result: SpeedResult) -> None:
        """Keep a speed test that was run on its own, so reports include it."""
        self._results.performance = {**(self._results.performance or {}),
                                     'bandwidth': asdict(BandwidthResult.from_speed(result))}

    def run_performance_tests(self, include_speed: bool = True) -> Dict[str, Any]:
        """Latency, jitter and loss, plus the speed test unless it is run separately."""
        gateway = self._network_scanner.gateway
        self._performance_tester = PerformanceTests(gateway=gateway)

        samples = get_nested(self._config, 'performance', 'latency_samples', default=10)
        jitter_samples = get_nested(self._config, 'performance', 'jitter_samples', default=20)
        probes = get_nested(self._config, 'performance', 'packet_loss_probes', default=50)
        bw_duration = get_nested(self._config, 'performance', 'bandwidth_duration', default=10.0)

        latency_results = asyncio.run(self._performance_tester.latency_test(samples=samples))
        jitter_result = asyncio.run(self._performance_tester.jitter_test(samples=jitter_samples))
        packet_loss_result = asyncio.run(self._performance_tester.packet_loss_test(probes=probes))

        self._performance_results = {
            'latency': latency_results,
            'jitter': jitter_result,
            'packet_loss': packet_loss_result,
        }

        # Serializable version
        result = {
            'latency': [asdict(r) for r in latency_results],
            'jitter': asdict(jitter_result),
            'packet_loss': asdict(packet_loss_result),
        }
        if include_speed:
            result['bandwidth'] = asdict(asyncio.run(
                self._performance_tester.bandwidth_estimate(test_duration=bw_duration)))
        elif 'bandwidth' in (self._results.performance or {}):
            result['bandwidth'] = self._results.performance['bandwidth']
        self._results.performance = result
        return result

    def scan_ports(self) -> Dict[str, Any]:
        target = self._network_scanner.gateway or 'localhost'
        self._port_scanner.target = target

        scan_type = get_nested(self._config, 'port_scanner', 'scan_type', default='common')
        if scan_type == 'quick':
            self._port_scanner.quick_scan()
        elif scan_type == 'range':
            start = get_nested(self._config, 'port_scanner', 'port_range_start', default=1)
            end = get_nested(self._config, 'port_scanner', 'port_range_end', default=1024)
            self._port_scanner.scan_port_range(start, end)
        else:
            self._port_scanner.scan_common_ports()

        open_ports = [asdict(p) for p in self._port_scanner.open_ports]
        dangerous_ports = [asdict(p) for p in self._port_scanner.get_dangerous_ports()]

        result = {
            'target': target,
            'open_ports': open_ports,
            'dangerous_ports': dangerous_ports,
        }
        self._results.ports = result
        return result

    def analyze_security(self) -> Dict[str, Any]:
        self._security_analyzer = SecurityAnalyzer(
            self._network_scanner,
            self._port_scanner,
            self._dns_analyzer,
            self._performance_tester,
            thresholds=get_nested(self._config, 'security', default={})
        )

        if self._performance_results:
            self._security_analyzer.set_performance_results(self._performance_results)

        self._security_analyzer.analyze()
        summary = self._security_analyzer.get_summary()

        issues = []
        for issue in self._security_analyzer.issues:
            issues.append({
                'category': issue.category,
                'title': issue.title,
                'description': issue.description,
                'risk_level': issue.risk_level.name,
                'recommendation': issue.recommendation,
                'auto_fixable': issue.auto_fixable,
            })

        result = {
            'score': summary['security_score'],
            'issues': issues,
            'summary': summary,
        }
        self._results.security = result
        return result

    def check_local_security(self) -> Dict[str, Any]:
        """Checks on this PC: ARP spoofing, SMB/RDP settings, odd connections."""
        arp = ArpAnalyzer(self._network_scanner.gateway)
        hardening = HardeningChecker()
        connections = self._network_scanner.get_process_connections()
        return {
            'arp_alerts': [asdict(a) for a in arp.detect_spoofing()],
            'arp_entries': len(arp.arp_table),
            'hardening': [asdict(i) for i in
                          hardening.check_smb_security() + hardening.check_rdp_security()],
            'connections': len(connections),
            'suspicious': [asdict(c) for c in connections if c.suspicious],
        }

    def get_optimization_plan(self) -> Dict[str, Any]:
        if self._security_analyzer is None:
            return {'plan': [], 'manual_recommendations': []}

        self._optimizer = NetworkOptimizer(
            self._security_analyzer,
            self._dns_analyzer
        )

        plan = self._optimizer.get_optimization_plan()
        manual_recs = self._optimizer.get_manual_recommendations()

        self._results.optimization_plan = plan
        self._results.manual_recommendations = manual_recs

        return {
            'plan': plan,
            'manual_recommendations': manual_recs,
        }

    def apply_optimizations(self) -> List[Dict[str, Any]]:
        if self._optimizer is None:
            return []

        results = self._optimizer.apply_all_optimizations()
        return [asdict(r) for r in results]

    def run_full_analysis(self) -> AnalysisResults:
        self.scan_network()
        self.scan_dns()
        self.run_performance_tests()
        self.scan_ports()
        self.analyze_security()
        self.get_optimization_plan()
        return self._results

    def export_report(self, format: str = 'json',
                      output_dir: Optional[str] = None) -> str:
        out_dir = output_dir or get_nested(self._config, 'export', 'output_dir', default='./reports')
        prefix = get_nested(self._config, 'export', 'filename_prefix', default='wifg')

        exporter = ReportExporter(output_dir=out_dir, filename_prefix=prefix)

        for key in self._REPORT_KEYS:
            if getattr(self._results, key):
                exporter.set_data(key, getattr(self._results, key))

        if format == 'html':
            return exporter.export_html()
        elif format == 'pdf':
            return exporter.export_pdf()
        else:
            return exporter.export_json()

    def _scan_record(self) -> Dict[str, Any]:
        """This session in the shape stored in the history database."""
        security = self._results.security or {}
        return {
            'security_score': security.get('score'),
            'total_issues': security.get('summary', {}).get('total_issues'),
            'scan_data': {key: getattr(self._results, key) for key in self._REPORT_KEYS
                          if getattr(self._results, key)},
        }

    def save_to_history(self, db_path: Optional[str] = None) -> int:
        record = self._scan_record()
        return ScanHistory(db_path).save_current_scan(
            record['scan_data'], record['security_score'], record['total_issues'])

    def compare_with_last_saved(self, db_path: Optional[str] = None) -> Dict[str, Any]:
        return ScanHistory(db_path).compare_with_latest(self._scan_record())

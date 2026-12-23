import logging
from typing import Dict, List, Optional, TYPE_CHECKING
from dataclasses import dataclass
from enum import Enum

from .network_scanner import NetworkScanner
from .port_scanner import PortScanner, PortInfo
from .dns_analyzer import DNSAnalyzer
from .config import DEFAULT_CONFIG
from .i18n import t

if TYPE_CHECKING:
    from .performance_tester import PerformanceTests, LatencyResult, PacketLossResult, JitterResult

logger = logging.getLogger(__name__)


ERROR_RATIO = 0.001


class RiskLevel(Enum):
    LOW = 'low'
    MEDIUM = 'medium'
    HIGH = 'high'
    CRITICAL = 'critical'


@dataclass
class SecurityIssue:
    category: str
    title: str
    description: str
    risk_level: RiskLevel
    recommendation: str
    auto_fixable: bool


class SecurityAnalyzer:
    def __init__(
        self,
        network_scanner: NetworkScanner,
        port_scanner: PortScanner,
        dns_analyzer: DNSAnalyzer,
        performance_tester: Optional["PerformanceTests"] = None,
        thresholds: Optional[Dict] = None
    ):
        self._limits = {**DEFAULT_CONFIG['security'], **(thresholds or {})}
        self._network_scanner = network_scanner
        self._port_scanner = port_scanner
        self._dns_analyzer = dns_analyzer
        self._performance_tester = performance_tester
        self._performance_results: Optional[Dict] = None
        self._issues: List[SecurityIssue] = []
        self._security_score: int = 100

    def set_performance_results(self, results: Dict) -> None:
        self._performance_results = results

    def analyze(self) -> None:
        self._issues = []
        self._security_score = 100

        self._analyze_ports()
        self._analyze_dns()
        self._analyze_network()
        self._analyze_performance()
        self._calculate_score()

    def _analyze_ports(self) -> None:
        dangerous_ports = self._port_scanner.get_dangerous_ports()

        for port_info in dangerous_ports:
            severity = RiskLevel.CRITICAL if port_info.risk_level == 'critical' else RiskLevel.HIGH

            self._issues.append(SecurityIssue(
                category=t('Port Security'),
                title=t('Dangerous port open: {port} ({service})', port=port_info.port, service=port_info.service),
                description=port_info.description,
                risk_level=severity,
                recommendation=self._port_scanner.get_recommendation(port_info),
                auto_fixable=False
            ))

    def _analyze_dns(self) -> None:
        for warning in self._dns_analyzer.dns_warnings:
            self._issues.append(SecurityIssue(
                category=t('DNS Security'),
                title=t('Unknown DNS provider'),
                description=warning,
                risk_level=RiskLevel.LOW,
                recommendation=t('Switch to a known public DNS provider (Cloudflare, Google)'),
                auto_fixable=True
            ))

    def _analyze_network(self) -> None:
        stats = self._network_scanner.get_network_stats()

        # Counters run since boot, so a count only matters relative to the traffic.
        packets = stats['packets_sent'] + stats['packets_recv']
        errors = stats['errors_in'] + stats['errors_out']
        drops = stats['drop_in'] + stats['drop_out']

        if errors > self._limits['error_threshold'] and errors > packets * ERROR_RATIO:
            self._issues.append(SecurityIssue(
                category=t('Network Health'),
                title=t('High network error rate'),
                description=t('Incoming errors: {errors_in}, Outgoing errors: {errors_out}',
                              errors_in=stats['errors_in'], errors_out=stats['errors_out']),
                risk_level=RiskLevel.MEDIUM,
                recommendation=t('Check your network connection and cables'),
                auto_fixable=False
            ))

        if drops > self._limits['drop_threshold'] and drops > packets * ERROR_RATIO:
            self._issues.append(SecurityIssue(
                category=t('Network Health'),
                title=t('Packet loss detected'),
                description=t('Dropped packets - Incoming: {drop_in}, Outgoing: {drop_out}',
                              drop_in=stats['drop_in'], drop_out=stats['drop_out']),
                risk_level=RiskLevel.LOW,
                recommendation=t('Restart your router or contact your ISP'),
                auto_fixable=False
            ))

        signal = self._network_scanner.signal_strength
        if signal is not None and signal < self._limits['signal_weak_dbm']:
            self._issues.append(SecurityIssue(
                category=t('WiFi Quality'),
                title=t('Weak WiFi signal'),
                description=t('Signal strength: {signal} dBm (weak)', signal=signal),
                risk_level=RiskLevel.LOW,
                recommendation=t('Move closer to the router or use a WiFi extender'),
                auto_fixable=False
            ))

    def _analyze_performance(self) -> None:
        if not self._performance_results:
            return

        latency_results = self._performance_results.get('latency', [])
        for result in latency_results:
            if result.avg_latency > self._limits['latency_high_ms'] and result.avg_latency != -1:
                self._issues.append(SecurityIssue(
                    category=t('Network Performance'),
                    title=t('High latency to {target}', target=result.target),
                    description=t('Average latency: {latency}ms (high latency can indicate network issues)',
                                  latency=result.avg_latency),
                    risk_level=RiskLevel.MEDIUM,
                    recommendation=t('Check your network connection or contact ISP'),
                    auto_fixable=False
                ))
            elif result.avg_latency > self._limits['latency_elevated_ms'] and result.avg_latency != -1:
                self._issues.append(SecurityIssue(
                    category=t('Network Performance'),
                    title=t('Elevated latency to {target}', target=result.target),
                    description=t('Average latency: {latency}ms', latency=result.avg_latency),
                    risk_level=RiskLevel.LOW,
                    recommendation=t('Consider optimizing network settings'),
                    auto_fixable=False
                ))

        jitter_result = self._performance_results.get('jitter')
        if jitter_result and jitter_result.jitter > self._limits['jitter_high_ms'] and jitter_result.jitter != -1:
            self._issues.append(SecurityIssue(
                category=t('Network Performance'),
                title=t('High network jitter detected'),
                description=t('Jitter: {jitter}ms (unstable connection)', jitter=jitter_result.jitter),
                risk_level=RiskLevel.MEDIUM,
                recommendation=t('High jitter affects real-time applications, check network stability'),
                auto_fixable=False
            ))

        packet_loss = self._performance_results.get('packet_loss')
        if packet_loss:
            if packet_loss.loss_percentage > self._limits['packet_loss_high_pct']:
                self._issues.append(SecurityIssue(
                    category=t('Network Performance'),
                    title=t('High packet loss detected'),
                    description=t('Packet loss: {loss}% ({lost}/{sent} packets lost)',
                                  loss=packet_loss.loss_percentage, lost=packet_loss.sent - packet_loss.received, sent=packet_loss.sent),
                    risk_level=RiskLevel.HIGH,
                    recommendation=t('Significant packet loss - check cables, router, or contact ISP'),
                    auto_fixable=False
                ))
            elif packet_loss.loss_percentage > self._limits['packet_loss_moderate_pct']:
                self._issues.append(SecurityIssue(
                    category=t('Network Performance'),
                    title=t('Moderate packet loss detected'),
                    description=t('Packet loss: {loss}%', loss=packet_loss.loss_percentage),
                    risk_level=RiskLevel.MEDIUM,
                    recommendation=t('Some packet loss detected - monitor for degradation'),
                    auto_fixable=False
                ))

    def _calculate_score(self) -> None:
        deductions = {
            RiskLevel.LOW: 5,
            RiskLevel.MEDIUM: 10,
            RiskLevel.HIGH: 20,
            RiskLevel.CRITICAL: 30
        }

        for issue in self._issues:
            self._security_score -= deductions[issue.risk_level]

        self._security_score = max(0, self._security_score)

    @property
    def issues(self) -> List[SecurityIssue]:
        return self._issues

    @property
    def security_score(self) -> int:
        return self._security_score

    def get_critical_issues(self) -> List[SecurityIssue]:
        return [i for i in self._issues if i.risk_level == RiskLevel.CRITICAL]

    def get_high_risk_issues(self) -> List[SecurityIssue]:
        return [i for i in self._issues if i.risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH)]

    def get_fixable_issues(self) -> List[SecurityIssue]:
        return [i for i in self._issues if i.auto_fixable]

    def get_summary(self) -> Dict:
        return {
            'security_score': self._security_score,
            'total_issues': len(self._issues),
            'critical_issues': len(self.get_critical_issues()),
            'high_risk_issues': len(self.get_high_risk_issues()),
            'fixable_issues': len(self.get_fixable_issues())
        }

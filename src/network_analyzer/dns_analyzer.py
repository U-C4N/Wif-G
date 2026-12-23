import subprocess
import socket
import re
import statistics
import struct
import random
import time
import logging
import platform
import concurrent.futures
from typing import Dict, List, Optional
from dataclasses import dataclass

from .i18n import t
from .system import text_mode

logger = logging.getLogger(__name__)


def validate_ip(ip: str) -> bool:
    """Validate IPv4 address format."""
    pattern = re.compile(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$')
    match = pattern.match(ip)
    if not match:
        return False
    return all(0 <= int(g) <= 255 for g in match.groups())


def build_dns_query(domain: str, transaction_id: int) -> bytes:
    """A records query with recursion desired."""
    header = struct.pack('>HHHHHH', transaction_id, 0x0100, 1, 0, 0, 0)
    name = b''.join(bytes([len(part)]) + part.encode() for part in domain.split('.'))
    return header + name + b'\x00' + struct.pack('>HH', 1, 1)


def query_dns(server: str, domain: str, timeout: float = 2.0) -> Optional[float]:
    """Milliseconds until server resolved domain, or None if it did not."""
    transaction_id = random.randint(0, 0xFFFF)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        start = time.perf_counter()
        try:
            sock.sendto(build_dns_query(domain, transaction_id), (server, 53))
            reply = sock.recv(2048)
        except OSError as e:
            logger.debug("DNS query to %s failed: %s", server, e)
            return None
        elapsed = (time.perf_counter() - start) * 1000
    if len(reply) < 12:
        return None
    reply_id, flags, _, answers = struct.unpack('>HHHH', reply[:8])
    if reply_id != transaction_id or flags & 0x000F or not answers:
        return None
    return round(elapsed, 2)


@dataclass
class DNSBenchmark:
    ip: str
    name: str
    median_ms: Optional[float]
    failed: int
    queries: int


BENCHMARK_DOMAINS = ['google.com', 'youtube.com', 'instagram.com', 'wikipedia.org',
                     'github.com', 'amazon.com', 'whatsapp.com', 'microsoft.com']


def benchmark_dns(servers: Dict[str, str], rounds: int = 2,
                  timeout: float = 1.0) -> List[DNSBenchmark]:
    """Measure each server (ip -> name) with popular domains, fastest first."""
    def measure(ip: str) -> DNSBenchmark:
        times = [query_dns(ip, domain, timeout)
                 for _ in range(rounds) for domain in BENCHMARK_DOMAINS]
        answered = [ms for ms in times if ms is not None]
        return DNSBenchmark(ip, servers[ip],
                            round(statistics.median(answered), 1) if answered else None,
                            len(times) - len(answered), len(times))

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(servers) or 1) as pool:
        results = list(pool.map(measure, servers))
    return sorted(results, key=lambda r: (r.median_ms is None, r.failed, r.median_ms))


@dataclass
class DNSServer:
    ip: str
    name: Optional[str]
    response_time: Optional[float]
    is_public_resolver: bool
    provider: str


class DNSAnalyzer:
    KNOWN_DNS_PROVIDERS = {
        '8.8.8.8': ('Google DNS', True),
        '8.8.4.4': ('Google DNS', True),
        '1.1.1.1': ('Cloudflare DNS', True),
        '1.0.0.1': ('Cloudflare DNS', True),
        '9.9.9.9': ('Quad9 DNS', True),
        '149.112.112.112': ('Quad9 DNS', True),
        '208.67.222.222': ('OpenDNS', True),
        '208.67.220.220': ('OpenDNS', True),
        '94.140.14.14': ('AdGuard DNS', True),
        '94.140.15.15': ('AdGuard DNS', True),
    }

    RECOMMENDED_DNS = [
        {'ip': '1.1.1.1', 'name': 'Cloudflare', 'description': 'Fastest and privacy-focused'},
        {'ip': '8.8.8.8', 'name': 'Google', 'description': 'Reliable and widely used'},
        {'ip': '9.9.9.9', 'name': 'Quad9', 'description': 'Security-focused, blocks malicious sites'},
    ]

    def __init__(self, timeout: float = 2.0):
        self._timeout = timeout
        self._current_dns: List[DNSServer] = []
        self._dns_leaks: List[str] = []
        self._dns_cache: Dict[str, Optional[float]] = {}
        self._is_windows = platform.system() == 'Windows'

    def analyze(self) -> None:
        self.clear_cache()
        self._scan_current_dns()
        self._check_dns_security()

    def _scan_current_dns(self) -> None:
        self._current_dns = []
        dns_servers = self._get_dns_from_resolv()

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            future_to_dns = {executor.submit(self._measure_dns_response_cached, dns_ip): dns_ip for dns_ip in dns_servers}

            for future in concurrent.futures.as_completed(future_to_dns):
                dns_ip = future_to_dns[future]
                provider, is_public = self.KNOWN_DNS_PROVIDERS.get(
                    dns_ip,
                    (t('ISP/Unknown'), False)
                )
                response_time = future.result()

                self._current_dns.append(DNSServer(
                    ip=dns_ip,
                    name=None,
                    response_time=response_time,
                    is_public_resolver=is_public,
                    provider=provider
                ))

    def _get_dns_from_resolv(self) -> List[str]:
        dns_servers = []

        if self._is_windows:
            return self._get_dns_windows()

        try:
            with open('/etc/resolv.conf', 'r') as f:
                for line in f:
                    if line.strip().startswith('nameserver'):
                        parts = line.split()
                        if len(parts) >= 2 and validate_ip(parts[1]):
                            dns_servers.append(parts[1])
        except FileNotFoundError:
            pass

        if not dns_servers:
            try:
                result = subprocess.run(
                    ['nmcli', 'dev', 'show'],
                    capture_output=True,
                    **text_mode(),
                    timeout=5
                )
                for line in result.stdout.split('\n'):
                    if 'DNS' in line:
                        match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                        if match and validate_ip(match.group(1)):
                            dns_servers.append(match.group(1))
            except (subprocess.TimeoutExpired, FileNotFoundError):
                logger.debug("Could not detect DNS servers via nmcli")

        return dns_servers

    def _get_dns_windows(self) -> List[str]:
        """Get DNS servers on Windows using nslookup and netsh."""
        dns_servers = []
        try:
            result = subprocess.run(
                ['netsh', 'interface', 'ipv4', 'show', 'dnsservers'],
                capture_output=True,
                **text_mode(),
                timeout=5
            )
            for line in result.stdout.split('\n'):
                match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                if match and validate_ip(match.group(1)):
                    ip = match.group(1)
                    if ip not in dns_servers:
                        dns_servers.append(ip)
        except (subprocess.TimeoutExpired, FileNotFoundError, subprocess.SubprocessError) as e:
            logger.debug("Could not get DNS via netsh: %s", e)

        if not dns_servers:
            try:
                result = subprocess.run(
                    ['nslookup', 'localhost'],
                    capture_output=True,
                    **text_mode(),
                    timeout=5
                )
                match = re.search(r'Address:\s*(\d+\.\d+\.\d+\.\d+)', result.stdout)
                if match and validate_ip(match.group(1)):
                    dns_servers.append(match.group(1))
            except (subprocess.TimeoutExpired, FileNotFoundError, subprocess.SubprocessError) as e:
                logger.debug("Could not get DNS via nslookup: %s", e)

        return dns_servers

    def _measure_dns_response_cached(self, dns_ip: str) -> Optional[float]:
        if dns_ip in self._dns_cache:
            return self._dns_cache[dns_ip]
        result = self._measure_dns_response(dns_ip)
        self._dns_cache[dns_ip] = result
        return result

    def _measure_dns_response(self, dns_ip: str) -> Optional[float]:
        if not validate_ip(dns_ip):
            logger.warning("Invalid DNS IP: %s", dns_ip)
            return None

        return query_dns(dns_ip, 'google.com', self._timeout)

    def clear_cache(self) -> None:
        self._dns_cache.clear()

    def _build_dns_query(self, domain: str) -> bytes:
        return build_dns_query(domain, random.randint(0, 0xFFFF))

    def _check_dns_security(self) -> None:
        self._dns_leaks = []
        for dns in self._current_dns:
            if not dns.is_public_resolver:
                self._dns_leaks.append(
                    t('DNS server {ip} ({provider}) is not a known public DNS - privacy policy unknown',
                      ip=dns.ip, provider=dns.provider)
                )

    @property
    def current_dns(self) -> List[DNSServer]:
        return self._current_dns

    @property
    def dns_warnings(self) -> List[str]:
        return self._dns_leaks

    def get_dns_recommendations(self) -> List[Dict]:
        recommendations = []

        has_public_dns = any(dns.is_public_resolver for dns in self._current_dns)

        if not has_public_dns:
            recommendations.append({
                'type': 'warning',
                'message': t('You are not using a known public DNS server'),
                'suggestion': t('Consider using Cloudflare (1.1.1.1) or Google (8.8.8.8) DNS')
            })

        slow_dns = [dns for dns in self._current_dns if dns.response_time and dns.response_time > 100]
        if slow_dns:
            recommendations.append({
                'type': 'performance',
                'message': t('Your DNS response time is slow'),
                'suggestion': t('Consider switching to faster DNS servers')
            })

        return recommendations

    def get_best_dns_recommendation(self) -> Dict:
        return self.RECOMMENDED_DNS[0]

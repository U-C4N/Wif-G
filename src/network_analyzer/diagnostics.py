"""Live fault finding, from the adapter outwards to the internet.

Each layer is tested on its own, so a failure can be blamed on the PC, the
Wi-Fi, the router, the provider or DNS instead of just "no internet".
"""
import http.client
import logging
import re
import socket
import urllib.error
import urllib.request
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from . import driver_checker, event_log, icmp, snapshot, wlan
from .dns_analyzer import query_dns
from .findings import CRITICAL, INFO, OK, SEVERITY_ORDER, WARNING, Finding
from .i18n import t
from .system import PowerShellError

logger = logging.getLogger(__name__)

INTERNET_TARGETS = ('1.1.1.1', '8.8.8.8')
PORTAL_URL = 'http://www.msftconnecttest.com/connecttest.txt'
PORTAL_TEXT = 'Microsoft Connect Test'
IPV6_TARGETS = ('2606:4700:4700::1111', '2001:4860:4860::8888')

GATEWAY_SLOW_MS = 20
GATEWAY_JITTER_MS = 15
INTERNET_SLOW_MS = 100
LOSS_WARNING_PCT = 2
LOSS_CRITICAL_PCT = 10
DNS_SLOW_MS = 100
CLOCK_SKEW_SECONDS = 300
WIFI_WEAK_DBM = -70
WIFI_VERY_WEAK_DBM = -80
ERROR_RATIO = 0.001
MIN_PACKETS_FOR_RATIO = 1000

Step = Tuple[str, Callable[[], List[Finding]]]


def loss_severity(loss: float) -> str:
    if loss >= LOSS_CRITICAL_PCT:
        return CRITICAL
    return WARNING if loss >= LOSS_WARNING_PCT else OK


def _numbers(stats: icmp.PingStats) -> str:
    return t('average {average} ms, jitter {jitter} ms, loss {loss}%',
             average=stats.avg_ms, jitter=stats.jitter_ms, loss=stats.loss_pct)


def _tcp_reachable(host: str, port: int, family: int = socket.AF_INET, timeout: float = 2.0) -> bool:
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


class NetworkDiagnostics:
    """Runs the checks in order; later ones use what earlier ones learned."""

    def __init__(self, check_driver_updates: bool = True):
        self._check_driver_updates = check_driver_updates
        self._pool = ThreadPoolExecutor(max_workers=8)
        self._updates: Optional[Future] = None
        self.state: Dict[str, Any] = {}
        self.wifi: Optional[wlan.WifiConnection] = None
        self.findings: List[Finding] = []
        self._internet_ok = False

    def steps(self) -> List[Step]:
        steps = [
            (t('Network adapter and IP address'), self.check_adapter),
            (t('Router link'), self.check_gateway),
            (t('Internet line'), self.check_internet),
            (t('DNS servers'), self.check_dns),
            (t('Web access and clock'), self.check_web),
            (t('Proxy settings'), self.check_proxy),
            (t('IPv6 and packet size'), self.check_ipv6_and_mtu),
            (t('Wi-Fi quality'), self.check_wifi),
            (t('Adapter error counters'), self.check_counters),
            (t('Windows network log (7 days)'), self.check_history),
            (t('Installed network drivers'), self.check_drivers),
        ]
        if self._check_driver_updates:
            steps.append((t('Windows Update driver search'),
                          self.check_updates))
        return steps

    def run(self) -> Iterator[Tuple[int, str, List[Finding]]]:
        """Run every step, yielding its results as soon as they are known."""
        try:
            for index, (label, check) in enumerate(self.steps()):
                found = self._guard(label, check)
                self.findings.extend(found)
                yield index, label, found
        finally:
            self._pool.shutdown(wait=False, cancel_futures=True)

    @staticmethod
    def _guard(label: str, check: Callable[[], List[Finding]]) -> List[Finding]:
        """A check that breaks reports "unknown" and does not stop the others."""
        try:
            return check()
        except (OSError, PowerShellError, KeyError, TypeError, ValueError) as e:
            logger.debug("%s failed", label, exc_info=True)
            return [Finding('tool', INFO, t('Could not check: {label}', label=label), str(e)[:200])]

    # -- live checks ------------------------------------------------------ #
    def check_adapter(self) -> List[Finding]:
        self.state = snapshot.collect()
        active = self.state['active']
        if active:
            speed = active['speed_bps'] / 1e6
            found = [Finding('adapter', OK, active['description'],
                             t('{speed:.0f} Mbps link', speed=speed))]
            if '802.3' in active['media'] and active['hardware'] and speed in (10, 100) \
                    and self._supports_gigabit():
                found.append(Finding(
                    'adapter', WARNING,
                    t('Cable link is only {speed:.0f} Mbps', speed=speed),
                    t('The adapter supports 1 Gbps or more.'),
                    t('Try a Cat5e/Cat6 cable and another router port.')))
            return found

        connected = {a['index'] for a in self.state['adapters'] if a['status'] == 'Up'}
        if not connected:
            return [Finding(
                'adapter', CRITICAL, t('Not connected to any network'),
                fix=t('Turn on Wi-Fi or plug in a cable. Check airplane mode.'))]
        no_lease = [a['ip'] for a in self.state['addresses']
                    if a['index'] in connected and a['ip'].startswith('169.254.')]
        if no_lease:
            return [Finding(
                'adapter', CRITICAL, t('The router gives no IP address (DHCP)'),
                no_lease[0], t('Restart the router, then renew the IP in the repair menu.'))]
        return [Finding('adapter', CRITICAL, t('No default gateway'),
                        fix=t('Set IP settings to automatic (DHCP).'))]

    def _supports_gigabit(self) -> bool:
        speeds = snapshot.find_property(self.state, '*SpeedDuplex')
        labels = ' '.join((speeds or {}).get('labels') or [])
        return bool(re.search(r'\d(?:[.,]\d)?\s*Gbps|1000', labels))

    def check_gateway(self) -> List[Finding]:
        gateway = self.state.get('gateway')
        if not gateway:
            return []
        if gateway == '0.0.0.0':
            return [Finding('lan', INFO, t('VPN or direct link: router test skipped'))]
        stats = icmp.ping_series(gateway, 20, 0.1)
        self.gateway_stats = stats
        if not stats.received:
            # Some routers ignore ping; only the internet check can tell.
            return [Finding('lan', INFO, t('Router ({gateway}) does not answer ping', gateway=gateway))]
        severity = loss_severity(stats.loss_pct)
        if severity == OK and (stats.avg_ms > GATEWAY_SLOW_MS or (stats.jitter_ms or 0) > GATEWAY_JITTER_MS):
            severity = WARNING
        if severity == OK:
            return [Finding('lan', OK, t('Router ({gateway}) is healthy', gateway=gateway),
                            _numbers(stats))]
        return [Finding(
            'lan', severity,
            t('Trouble between this PC and the router'),
            _numbers(stats),
            t('The fault is at home, not at the provider. Move closer, leave 2.4 GHz for 5 GHz, or use a cable.')
            if snapshot.is_wifi(self.state.get('active')) else
            t('Change the network cable and router port.'))]

    def check_internet(self) -> List[Finding]:
        if not self.state.get('gateway'):
            return []
        results = list(self._pool.map(lambda ip: icmp.ping_series(ip, 20, 0.1), INTERNET_TARGETS))
        best = min(results, key=lambda s: (s.loss_pct, s.avg_ms or 0))
        if not best.received:
            if any(self._pool.map(lambda ip: _tcp_reachable(ip, 443), INTERNET_TARGETS)):
                self._internet_ok = True
                return [Finding('internet', INFO, t('Internet works but ping is blocked'))]
            return [Finding(
                'internet', CRITICAL, t('The router has no internet access'),
                t('1.1.1.1 and 8.8.8.8 did not answer.'),
                t('Power the router off for 30 seconds. If that fails, call your provider.'))]
        self._internet_ok = True
        severity = loss_severity(best.loss_pct)
        if severity == OK and best.avg_ms > INTERNET_SLOW_MS:
            severity = WARNING
        if severity == OK:
            return [Finding('internet', OK, t('Internet line is healthy'),
                            f'{best.target}: {_numbers(best)}')]
        home = getattr(self, 'gateway_stats', None)
        home_bad = home is not None and home.received and (
            home.loss_pct >= LOSS_WARNING_PCT or home.avg_ms > GATEWAY_SLOW_MS)
        return [Finding(
            'internet', severity, t('Loss or delay on the internet line'),
            f'{best.target}: {_numbers(best)}',
            t('Fix the router link problem first.') if home_bad else
            t('The router link is clean, so the line is at fault. Stop downloads and retry; if it stays, call your '
              'provider.'))]

    def check_dns(self) -> List[Finding]:
        servers = self.state.get('dns') or []
        if not self.state.get('gateway'):
            return []
        if not servers:
            return [Finding('dns', WARNING, t('No IPv4 DNS server is set'),
                            fix=t('Pick a DNS server in the speed menu.'))]

        def probe(server: str) -> List[Optional[float]]:
            return [query_dns(server, d) for d in ('google.com', 'microsoft.com', 'wikipedia.org')]

        found = []
        for server, times in zip(servers, self._pool.map(probe, servers)):
            answered = [ms for ms in times if ms is not None]
            if not answered:
                found.append(Finding(
                    'dns', CRITICAL if len(servers) == 1 else WARNING,
                    t('DNS server {server} does not answer', server=server),
                    t('Sites do not open by name.'),
                    t('Apply a working DNS in the speed menu.')))
                continue
            average = sum(answered) / len(answered)
            slow = average > DNS_SLOW_MS or len(answered) < len(times)
            found.append(Finding(
                'dns', WARNING if slow else OK,
                t('DNS {server} is slow or unstable', server=server) if slow else f'DNS {server}',
                t('{average:.0f} ms, {answered}/{total} answers',
                  average=average, answered=len(answered), total=len(times)),
                t('Run the DNS benchmark in the speed menu.')
                if slow else ''))
        return found

    def check_web(self) -> List[Finding]:
        if self._check_driver_updates:
            # Started only now, so it does not disturb the latency tests.
            self._updates = self._pool.submit(driver_checker.find_updates)
        if not self._internet_ok:
            return []
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(PORTAL_URL, timeout=5) as response:
                body = response.read(200).decode('utf-8', 'replace')
                server_date = response.headers.get('Date')
        except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
            return [Finding('web', WARNING, t('Could not open a web page'), str(e),
                            t('Check the firewall or the antivirus web filter.'))]
        if PORTAL_TEXT not in body:
            return [Finding('web', CRITICAL, t('The network wants you to sign in'),
                            fix=t('Open http://neverssl.com in a browser and sign in.'))]
        found = [Finding('web', OK, t('Web access works'))]
        if server_date:
            skew = abs((datetime.now(timezone.utc) - parsedate_to_datetime(server_date)).total_seconds())
            if skew > CLOCK_SKEW_SECONDS:
                found.append(Finding(
                    'web', CRITICAL, t('The PC clock is wrong'),
                    t('Off by {minutes:.0f} minutes; secure sites will fail.', minutes=skew / 60),
                    t('Settings > Time & language > Sync now.')))
        return found

    def check_proxy(self) -> List[Finding]:
        proxy = self.state.get('proxy') or {}
        found = []
        if proxy.get('enabled') and proxy.get('server'):
            address = proxy['server'].split(';')[0].split('=')[-1]
            host, _, port = address.rpartition(':')
            alive = port.isdigit() and _tcp_reachable(host.split('//')[-1], int(port))
            found.append(Finding(
                'web', INFO if alive else CRITICAL,
                t('Proxy is on: {address}', address=address),
                '' if alive else t('But it does not answer, so browsers cannot connect.'),
                '' if alive else t('Turn it off in Settings > Network > Proxy.')))
        if proxy.get('script'):
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(proxy['script'], timeout=3):
                    alive = True
            except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
                alive = False
            found.append(Finding(
                'web', INFO if alive else WARNING,
                t('An automatic proxy script (PAC) is in use'),
                proxy['script'],
                '' if alive else t('The script cannot be loaded, so sites open slowly. Remove it if unused.')))
        return found or [Finding('web', OK, t('No proxy'))]

    def check_ipv6_and_mtu(self) -> List[Finding]:
        if not self._internet_ok:
            return []
        found = []
        if self.state.get('ipv6'):
            works = any(self._pool.map(lambda ip: _tcp_reachable(ip, 443, socket.AF_INET6), IPV6_TARGETS))
            found.append(Finding('internet', OK, t('IPv6 works')) if works else Finding(
                'internet', WARNING, t('IPv6 is assigned but does not work'),
                t('Some sites open with a delay.'),
                t('Turn IPv6 off on the router or tell your provider.')))
        mtu = self.state.get('mtu')
        if mtu and mtu <= 1500:
            reply = icmp.ping(INTERNET_TARGETS[0], 1000, mtu - 28, True)
            reply = reply if reply.ok else icmp.ping(INTERNET_TARGETS[0], 1000, mtu - 28, True)
            if reply.status == icmp.IP_REQ_TIMED_OUT:
                found.append(Finding(
                    'internet', WARNING, t('Large packets vanish silently'),
                    t('A {mtu}-byte packet got no answer; some sites may hang.', mtu=mtu),
                    t('Apply the MTU option in the speed menu.')))
        return found

    def check_wifi(self) -> List[Finding]:
        if not snapshot.is_wifi(self.state.get('active')):
            return []
        try:
            self.wifi = wlan.current_connection()
        except wlan.WlanAccessDenied:
            return [Finding('wifi', INFO, t('Wi-Fi details are hidden'),
                            fix=t('Turn on Settings > Privacy > Location.'))]
        link = self.wifi
        if link is None:
            return []
        summary = f'{link.phy}, {link.band or "?"}, ' + t('channel') + f' {link.channel}, {link.rssi} dBm'
        if link.rssi is not None and link.rssi < WIFI_WEAK_DBM:
            return [Finding(
                'wifi', CRITICAL if link.rssi < WIFI_VERY_WEAK_DBM else WARNING,
                t('Weak Wi-Fi signal'), summary,
                t('Move closer, place the router high and in the open, or add a mesh point.'))]
        if link.band == '2.4GHz':
            return [Finding(
                'wifi', WARNING, t('You are on the slower 2.4 GHz band'), summary,
                t('Join the router\'s 5 GHz network.'))]
        return [Finding('wifi', OK, t('Wi-Fi is healthy: {ssid}', ssid=link.ssid), summary)]

    def check_counters(self) -> List[Finding]:
        stats = self.state.get('stats')
        if not stats:
            return []
        bad = stats['errors'] + stats['drops']
        detail = t('{errors} errors, {drops} drops / {packets} packets',
                   errors=stats['errors'], drops=stats['drops'], packets=stats['packets'])
        if stats['packets'] >= MIN_PACKETS_FOR_RATIO and bad / stats['packets'] > ERROR_RATIO:
            return [Finding('adapter', WARNING, t('The adapter has packet errors'),
                            detail, t('Change the cable and update the network driver.'))]
        return [Finding('adapter', OK, t('No packet errors'), detail)]

    def check_history(self) -> List[Finding]:
        return event_log.findings_from_events(
            event_log.read_events(), self.wifi.ssid if self.wifi else None) or [
            Finding('history', OK, t('No network faults logged in 7 days'))]

    def check_drivers(self) -> List[Finding]:
        return driver_checker.check_installed(self.state) if self.state else []

    def check_updates(self) -> List[Finding]:
        if self._updates is None:
            return []
        try:
            return driver_checker.findings_from_updates(self._updates.result(timeout=100))
        except PowerShellError as e:
            return [Finding('driver', INFO,
                            t('Windows Update search failed, update state unknown'), str(e)[:200])]


def problems(findings: List[Finding]) -> List[Finding]:
    return sorted((f for f in findings if f.is_problem), key=lambda f: SEVERITY_ORDER[f.severity])


def verdict(findings: List[Finding]) -> Tuple[str, str]:
    """One-line conclusion: where the fault is right now."""
    live = [f for f in findings if f.is_problem]
    causes = [
        ('adapter', t('The fault is in this PC\'s connection')),
        ('lan', t('The fault is between this PC and the router')),
        ('internet', t('The fault is on the line or in the router')),
        ('dns', t('The fault is the DNS server')),
        ('web', t('The fault is in the web access settings')),
        ('wifi', t('Connected, but Wi-Fi quality is low')),
        ('driver', t('Connected, but a driver needs attention')),
        ('history', t('No fault right now, but there were some before')),
    ]
    for area, text in causes:
        severities = [f.severity for f in live if f.area == area]
        if severities:
            return (CRITICAL if CRITICAL in severities else WARNING), text
    if any(f.area == 'tool' for f in findings):
        # A check that could not run proves nothing about the network.
        return WARNING, t('Some checks could not run, the result is incomplete')
    return OK, t('No network fault found')

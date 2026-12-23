"""What a report says, independent of how HTML and PDF draw it."""
import math
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from . import diagnostics
from .findings import CRITICAL, INFO, OK, SEVERITY_ORDER, WARNING, Finding
from .i18n import mark, t

VERSION = '2.1.0'

# Speeds from which an everyday use works well.
SPEED_USES = ((8, mark('HD video')), (25, mark('4K video')), (100, mark('Several 4K streams')))
RISK_SEVERITY = {'low': INFO, 'medium': WARNING, 'high': WARNING, 'critical': CRITICAL}
RISK_LABELS = {'low': mark('low risk'), 'medium': mark('medium risk'), 'high': mark('high risk'),
               'critical': mark('critical risk')}
_OPTION_STATES = {'recommended': mark('recommended'), 'optional': mark('optional'), 'optimal': mark('already good')}

WIFI, CABLE, LINE = 'wifi', 'cable', 'line'


@dataclass
class Stop:
    """One device on the way from this PC to the internet."""
    name: str
    address: str = ''


@dataclass
class Link:
    kind: str
    severity: Optional[str]
    facts: List[str]
    strength: float = 1.0  # Wi-Fi signal from 0 (gone) to 1 (excellent)


@dataclass
class Speed:
    download: Optional[float]
    upload: Optional[float]
    idle_ms: Optional[float]
    loaded_ms: Optional[float]
    server: str

    @property
    def rows(self) -> List[Tuple[str, Optional[float]]]:
        return [(t('Download'), self.download), (t('Upload'), self.upload)]

    @property
    def axis_top(self) -> int:
        """End of the logarithmic axis that starts at 1 Mbps."""
        return 10 ** max(3, math.ceil(math.log10(max(self.download or 1, self.upload or 1))))

    def position(self, mbps: float) -> float:
        """Place on the axis, from 0 to 1."""
        return max(0.0, math.log10(max(mbps, 1)) / math.log10(self.axis_top))


@dataclass
class Table:
    title: str
    rows: List[List[str]]
    headers: List[str] = field(default_factory=list)


@dataclass
class Report:
    title: str
    created: str
    severity: str
    verdict: str
    stops: List[Stop]
    links: List[Link]
    speed: Optional[Speed]
    speed_note: str
    problems: List[Finding]
    notices: List[Finding]
    healthy: List[Finding]
    score: Optional[int]
    tables: List[Table]


def severity_of_score(score: int) -> str:
    return OK if score >= 80 else WARNING if score >= 60 else CRITICAL


def _with_unit(value: Any, unit: str) -> str:
    return '-' if value in (None, -1) else f'{value} {unit}'


def _worst(*severities: Optional[str]) -> Optional[str]:
    return min((s for s in severities if s), key=SEVERITY_ORDER.get, default=None)


def _latency_to(performance: Dict, wanted) -> Optional[float]:
    """Best average among the matching targets that answered."""
    return min((r['avg_latency'] for r in performance.get('latency', [])
                if wanted(r['target']) and r['avg_latency'] != -1), default=None)


def _path(data: Dict[str, Any], findings: List[Finding]) -> Tuple[List[Stop], List[Link]]:
    network = data.get('network')
    if not network:
        return [], []
    performance = data.get('performance') or {}
    gateway, signal = network.get('gateway'), network.get('signal_strength')

    def found(*areas: str) -> Optional[str]:
        return _worst(*(f.severity for f in findings if f.area in areas and f.severity != INFO))

    home_ms = _latency_to(performance, lambda target: target == gateway)
    home_facts, home = [], found('adapter', 'lan', 'wifi')
    if signal is not None:
        home_facts.append(f'{signal} dBm')
        home = _worst(home, CRITICAL if signal < diagnostics.WIFI_VERY_WEAK_DBM else
                      WARNING if signal < diagnostics.WIFI_WEAK_DBM else OK)
    if home_ms is not None:
        home_facts.append(f'{home_ms} ms')
        home = _worst(home, WARNING if home_ms > diagnostics.GATEWAY_SLOW_MS else OK)

    line_ms = _latency_to(performance, lambda target: target != gateway)
    loss = (performance.get('packet_loss') or {}).get('loss_percentage')
    line_facts, line = [], found('internet')
    if line_ms is not None:
        line_facts.append(f'{line_ms} ms')
        line = _worst(line, WARNING if line_ms > diagnostics.INTERNET_SLOW_MS else OK)
    elif performance.get('latency'):
        line = CRITICAL
    if loss is not None:
        line_facts.append(f"{t('Packet loss')} {t('{value}%', value=loss)}")
        line = _worst(line, diagnostics.loss_severity(loss))

    wireless = bool(network.get('ssid'))
    strength = 1.0 if signal is None else max(0.0, min(1.0, (signal + 90) / 45))
    return (
        [Stop(t('This PC'), network.get('local_ip') or ''), Stop(t('Router'), gateway or ''), Stop(t('Internet'))],
        [Link(WIFI if wireless else CABLE, home, [network.get('ssid') or t('Cable'), *home_facts], strength),
         Link(LINE, line, line_facts)])


def _speed(data: Dict[str, Any]) -> Tuple[Optional[Speed], str]:
    """The measured speed, or the reason why there is none."""
    measured = (data.get('performance') or {}).get('bandwidth')
    if not measured:
        return None, t('Speed was not measured. Run the speed test, then create the report again.')
    download, upload = measured['download_speed_mbps'] or None, measured.get('upload_speed_mbps') or None
    if download is None and upload is None:
        return None, t('No test server answered, so the speed is unknown. Try again later.')
    server = measured.get('server')
    return (Speed(download, upload, measured.get('idle_latency_ms'), measured.get('loaded_latency_ms'), server or ''),
            t('Measured with {server}', server=server) if server else '')


def _tables(data: Dict[str, Any]) -> List[Table]:
    tables = []
    if data.get('network'):
        network = data['network']
        tables.append(Table(t('Network information'), [
            ['Wi-Fi', network.get('ssid') or '-'],
            [t('Signal'), _with_unit(network.get('signal_strength'), 'dBm')],
            [t('Local IP'), network.get('local_ip') or '-'],
            [t('Gateway'), network.get('gateway') or '-']]))
    performance = data.get('performance') or {}
    if performance.get('latency'):
        rows = [[r['target'], *(_with_unit(r[key], 'ms') for key in ('avg_latency', 'min_latency', 'max_latency'))]
                for r in performance['latency']]
        tables.append(Table(t('Latency'), rows, [t('Target'), t('Average'), t('Min'), t('Max')]))
        tables.append(Table(t('Stability'), [
            [t('Jitter'), _with_unit(performance['jitter']['jitter'], 'ms')],
            [t('Packet loss'), t('{value}%', value=performance['packet_loss']['loss_percentage'])]]))
    if data.get('dns'):
        tables.append(Table('DNS', [
            [s['ip'], s['provider'], _with_unit(s['response_time'], 'ms')] for s in data['dns']['servers']],
            ['IP', t('Provider'), t('Response')]))
    if data.get('ports') and data['ports']['open_ports']:
        ports = data['ports']
        tables.append(Table(f"{t('Open ports')} ({ports['target']})", [
            [str(p['port']), p['service'], t(RISK_LABELS[p['risk_level']]), p['description']]
            for p in ports['open_ports']],
            [t('Port'), t('Service'), t('Risk'), t('Description')]))
    if data.get('speed_options'):
        tables.append(Table(t('Speed options'), [
            [o['title'], o['current'], o['target'], t(_OPTION_STATES[o['status']])] for o in data['speed_options']],
            [t('Setting'), t('Now'), t('Target'), t('State')]))
    return [table for table in tables if table.rows]


def build(data: Dict[str, Any]) -> Report:
    checks = [Finding(**f) for f in data.get('diagnostics') or []]
    security = data.get('security') or {}
    issues = [Finding('security', RISK_SEVERITY[i['risk_level'].lower()], i['title'], i['description'],
                      i['recommendation']) for i in security.get('issues', [])]
    everything = sorted(checks + issues, key=lambda f: SEVERITY_ORDER[f.severity])
    problems = [f for f in everything if f.is_problem]

    if checks:
        severity, verdict = diagnostics.verdict(checks)
    elif problems:
        severity, verdict = problems[0].severity, t('Some things need attention')
    elif security:
        severity, verdict = OK, t('No issues found')
    else:
        severity, verdict = INFO, t('Network overview')

    stops, links = _path(data, checks)
    speed, speed_note = _speed(data)
    return Report(
        title=t('Wif-G Network Report'), created=f'{datetime.now():%Y-%m-%d %H:%M}',
        severity=severity, verdict=verdict, stops=stops, links=links, speed=speed, speed_note=speed_note,
        problems=problems, notices=[f for f in everything if f.severity == INFO],
        healthy=[f for f in everything if f.severity == OK], score=security.get('score'), tables=_tables(data))

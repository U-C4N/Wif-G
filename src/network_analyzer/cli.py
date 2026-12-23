"""Terminal output: every table, panel and live view, built with rich."""
import os
import time
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from rich import box
from rich.align import Align
from rich.console import Console, Group
from rich.live import Live
from rich.markup import escape
from rich.panel import Panel
from rich.rule import Rule
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

from . import diagnostics, speed_optimizer
from .app import NetworkAnalyzerEngine
from .findings import CRITICAL, INFO, OK, WARNING, Finding
from .i18n import t
from .report_content import VERSION
from .speedtest import SpeedResult

LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'logs')

# Symbols that the classic console font also has, unlike emoji and check marks.
_MARKS = {OK: ('√', 'green'), INFO: ('•', 'cyan'), WARNING: ('▲', 'yellow'), CRITICAL: ('×', 'bold red')}
_RISK_STYLES = {'low': 'green', 'medium': 'yellow', 'high': 'red', 'critical': 'bold red'}
_BAR_WIDTH = 30

_LOGO = (
    '██╗    ██╗██╗███████╗       ██████╗ ',
    '██║    ██║██║██╔════╝      ██╔════╝ ',
    '██║ █╗ ██║██║█████╗  █████╗██║  ███╗',
    '██║███╗██║██║██╔══╝  ╚════╝██║   ██║',
    '╚███╔███╔╝██║██║           ╚██████╔╝',
    ' ╚══╝╚══╝ ╚═╝╚═╝            ╚═════╝ ',
)
_LOGO_COLORS = ('#00d7ff', '#00c3ff', '#00afff', '#2f97ff', '#5f7fff', '#8767ff')


def _bar(fraction: float, style: str, width: int = _BAR_WIDTH) -> Text:
    filled = round(max(0.0, min(1.0, fraction)) * width)
    return Text.assemble(('█' * filled, style), ('░' * (width - filled), 'grey37'))


def _by_limit(value: float, good: float, fair: float) -> str:
    return 'green' if value <= good else ('yellow' if value <= fair else 'red')


def _signal_style(dbm: int) -> Tuple[str, str]:
    if dbm >= -60:
        return 'green', t('excellent')
    if dbm >= -70:
        return 'yellow', t('good')
    return 'red', t('weak')


class NetworkAnalyzerCLI:
    """UI layer - handles all terminal output."""

    def __init__(self, engine: NetworkAnalyzerEngine, console: Optional[Console] = None):
        self._engine = engine
        self.console = console or Console(highlight=False)

    # -- general ---------------------------------------------------------- #
    def print_banner(self, status: Optional[Text] = None) -> None:
        logo = Text('\n').join(Text(line, style=color) for line, color in zip(_LOGO, _LOGO_COLORS))
        subtitle = Text(t('Network diagnosis, speed and security tool')
                        + f'  v{VERSION}', style='grey70')
        parts = [Align.center(logo), Text(), Align.center(subtitle)]
        if status:
            parts += [Text(), Align.center(status)]
        self.console.print(Panel(Group(*parts), box=box.ROUNDED, border_style='#2f97ff', padding=(1, 2)))

    def print_section(self, title: str) -> None:
        self.console.print()
        self.console.print(Rule(f'[bold]{title}[/bold]', style='#2f97ff', align='left'))

    def working(self, message: str):
        """Spinner shown while a blocking call runs."""
        return self.console.status(f'[cyan]{escape(message)}...[/cyan]', spinner='line')

    def print_info(self, message: str) -> None:
        self._mark(INFO, message)

    def print_warning(self, message: str) -> None:
        self._mark(WARNING, message)

    def print_danger(self, message: str) -> None:
        self._mark(CRITICAL, message)

    def print_success(self, message: str) -> None:
        self._mark(OK, message)

    def _mark(self, severity: str, message: str) -> None:
        mark, style = _MARKS[severity]
        self.console.print(Text.assemble((f' {mark} ', style), message))

    def _table(self, *columns: str, title: Optional[str] = None) -> Table:
        table = Table(title=title, box=box.SIMPLE_HEAD, header_style='bold cyan', title_justify='left',
                      title_style='bold', pad_edge=False)
        for column in columns:
            table.add_column(column)
        return table

    @staticmethod
    def _format_bytes(value: float) -> str:
        for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
            if value < 1024:
                return f'{value:.1f} {unit}'
            value /= 1024
        return f'{value:.1f} PB'

    # -- diagnosis -------------------------------------------------------- #
    def run_diagnostics(self, runner: diagnostics.NetworkDiagnostics) -> List[Finding]:
        """Show the check list filling up live, then the conclusion."""
        labels = [label for label, _ in runner.steps()]
        done: Dict[int, Tuple[List[Finding], float]] = {}
        spinner = Spinner('line', style='cyan')

        def view() -> Table:
            table = Table(box=None, show_header=False, padding=(0, 1), expand=True)
            table.add_column(width=1)
            table.add_column(no_wrap=True)
            table.add_column(ratio=1, overflow='ellipsis', no_wrap=True)
            table.add_column(justify='right', style='grey50', width=6, no_wrap=True)
            for index, label in enumerate(labels):
                if index in done:
                    found, seconds = done[index]
                    worst = min((f.severity for f in found), key=diagnostics.SEVERITY_ORDER.get, default=None)
                    if worst is None:
                        table.add_row('-', Text(label, 'grey50'), Text(t('skipped'), 'grey50'), '')
                        continue
                    mark, style = _MARKS[worst]
                    headline = next(f for f in found if f.severity == worst)
                    more = f'  (+{len(found) - 1})' if len(found) > 1 else ''
                    table.add_row(Text(mark, style), label,
                                  Text(headline.title + more, 'grey70' if worst in (OK, INFO) else style),
                                  f'{seconds:.1f} s')
                elif index == len(done):
                    table.add_row(spinner, Text(label, 'bold cyan'), '', '')
                else:
                    table.add_row('', Text(label, 'grey50'), '', '')
            return table

        findings: List[Finding] = []
        with Live(view(), console=self.console, refresh_per_second=10) as live:
            started = time.perf_counter()
            for index, _, found in runner.run():
                done[index] = (found, time.perf_counter() - started)
                findings += found
                started = time.perf_counter()
                live.update(view())
        self.display_findings(findings)
        return findings

    def display_findings(self, findings: List[Finding]) -> None:
        severity, text = diagnostics.verdict(findings)
        mark, style = _MARKS[severity]
        self.console.print()
        self.console.print(Panel(Text(f'{mark}  {text}', style=style, justify='center'),
                                 title=t('RESULT'), border_style=style, box=box.HEAVY, padding=(1, 2)))
        for finding in diagnostics.problems(findings):
            mark, style = _MARKS[finding.severity]
            body = Text(finding.detail, 'grey70')
            if finding.fix:
                body.append('\n' if finding.detail else '')
                body.append(t('Fix: '), 'bold green').append(finding.fix, 'green')
            self.console.print(Panel(body, title=f'[{style}]{mark} {escape(finding.title)}[/{style}]',
                                     title_align='left', border_style=style, box=box.ROUNDED, padding=(0, 2)))
        for finding in (f for f in findings if f.severity == INFO):
            self.print_info(finding.title + (f" - {finding.detail.splitlines()[0]}" if finding.detail else ''))

    # -- speed ------------------------------------------------------------ #
    def run_speed_test(self, test: Callable[..., SpeedResult]) -> SpeedResult:
        rates = {'download': 0.0, 'upload': 0.0}
        progress = {'download': 0.0, 'upload': 0.0}
        phase = ['latency']

        def view() -> Panel:
            table = Table(box=None, show_header=False, padding=(0, 1))
            for kind, label, style in (('download', t('Download'), 'cyan'),
                                       ('upload', t('Upload'), 'magenta')):
                table.add_row(Text(label, 'bold' if phase[0] == kind else 'grey50'),
                              _bar(progress[kind], style), Text(f'{rates[kind]:8.1f} Mbps', f'bold {style}'))
            state = t('Measuring idle latency') if phase[0] == 'latency' else ''
            return Panel(Group(table, Text(state, 'grey50')), title=t('SPEED TEST'),
                         border_style='#2f97ff', padding=(1, 2))

        with Live(view(), console=self.console, refresh_per_second=10) as live:
            def on_progress(kind: str, rate: float, fraction: float) -> None:
                if kind != phase[0] and phase[0] in progress:
                    progress[phase[0]] = 1.0
                phase[0] = kind
                if kind in rates:
                    rates[kind], progress[kind] = rate, fraction
                live.update(view())

            result = test(on_progress=on_progress)
            rates['download'], rates['upload'] = result.download_mbps or 0, result.upload_mbps or 0
            progress.update(download=1.0, upload=1.0)
            phase[0] = 'done'
            live.update(view())
        self.display_speed(result)
        return result

    def display_speed(self, result: SpeedResult) -> None:
        if result.download_mbps is None and result.upload_mbps is None:
            self.print_danger(t('The test server is unreachable, speed is unknown.'))
            return
        table = self._table(t('Measure'), t('Value'), t('Meaning'))

        def number(value: Optional[float], unit: str) -> str:
            return f'{value} {unit}' if value is not None else t('unknown')

        down = result.download_mbps
        uses = '' if down is None else (
            t('several 4K streams at once') if down >= 100 else
            t('one 4K stream') if down >= 25 else
            t('HD streaming') if down >= 8 else t('slow for video'))
        table.add_row(t('Download'), number(down, 'Mbps'), uses)
        table.add_row(t('Upload'), number(result.upload_mbps, 'Mbps'), '')
        table.add_row(t('Idle latency'), number(result.idle_ms, 'ms'), '')
        rise = result.bufferbloat_ms
        meaning = '' if rise is None else (
            t('games and calls survive downloads') if rise < 30 else
            t('games may lag during downloads') if rise < 100 else
            t('line chokes when busy; enable QoS/SQM on the router'))
        table.add_row(t('Latency under load'), number(result.loaded_ms, 'ms'),
                      Text(meaning, _by_limit(rise, 30, 100) if rise is not None else ''))
        self.console.print(table)
        footer = [t('Data used: {size}', size=self._format_bytes(result.bytes_used))]
        if result.server:
            footer.insert(0, t('Measured with {server}', server=result.server))
        self.console.print(Text(' ' + '. '.join(footer), 'grey50'))

    def display_speed_options(self, report: speed_optimizer.SpeedReport) -> None:
        self.print_section(t('SPEED OPTIONS'))
        self._display_dns_race(report)
        states = {
            speed_optimizer.RECOMMENDED: Text(t('RECOMMENDED'), 'bold yellow'),
            speed_optimizer.OPTIONAL: Text(t('optional'), 'cyan'),
            speed_optimizer.OPTIMAL: Text(t('√ already good'), 'green'),
        }
        if report.options:
            table = self._table(t('Setting'), t('Now'), t('Target'), t('State'))
            for option in report.options:
                name = Text(option.title, 'bold')
                target = option.target
                if option.status == speed_optimizer.OPTIMAL:
                    target = '-'
                else:
                    name.append(f'\n{option.why}', 'not bold grey70')
                table.add_row(name, option.current, target, states[option.status])
            self.console.print(table)
        for tip in report.tips:
            self.print_info(tip)

    def _display_dns_race(self, report: speed_optimizer.SpeedReport) -> None:
        answered = [d.median_ms for d in report.dns if d.median_ms is not None]
        if not answered:
            return
        slowest = max(answered)
        table = self._table('DNS', 'IP', t('Response time (shorter is better)'), '')
        for entry in report.dns:
            if entry.median_ms is None:
                table.add_row(entry.name, entry.ip, Text(t('no answer'), 'red'), '')
                continue
            lost = t(' ({count} lost)', count=entry.failed) if entry.failed else ''
            table.add_row(entry.name, entry.ip,
                          _bar(entry.median_ms / slowest, _by_limit(entry.median_ms, 20, 60), 24),
                          f'{entry.median_ms} ms{lost}')
        self.console.print(table)

    def display_apply_results(self, results: List[speed_optimizer.ApplyResult]) -> None:
        for result in results:
            (self.print_success if result.success else self.print_danger)(f'{result.title}: {result.message}')
        self._write_log(results)

    def _write_log(self, results: List[speed_optimizer.ApplyResult]) -> None:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(os.path.join(LOG_DIR, 'changes.log'), 'a', encoding='utf-8') as f:
            for result in results:
                f.write(f"{datetime.now():%Y-%m-%d %H:%M:%S}  {'OK  ' if result.success else 'FAIL'}  "
                        f'{result.title}: {result.message}\n')

    # -- drivers ---------------------------------------------------------- #
    def display_drivers(self, adapters: List[Dict[str, Any]]) -> None:
        self.print_section(t('NETWORK DRIVERS'))
        table = self._table(t('Adapter'), t('Version'), t('Date'),
                            t('Provider'), t('State'))
        for adapter in adapters:
            up = adapter['status'] == 'Up'
            table.add_row(adapter['description'], adapter['driver_version'] or '?', adapter['driver_date'] or '?',
                          adapter['driver_provider'] or '?',
                          Text(t('connected') if up else t('not connected'),
                               'green' if up else 'grey50'))
        self.console.print(table)

    def display_driver_findings(self, findings: List[Finding]) -> None:
        for finding in findings:
            text = finding.title + (f' - {finding.detail}' if finding.detail else '')
            self._mark(finding.severity, text)
            if finding.fix:
                self.console.print(Text(f'   {finding.fix}', 'green'))

    # -- scans ------------------------------------------------------------ #
    def display_network(self, data: Dict) -> None:
        self.print_section(t('NETWORK INFORMATION'))
        grid = Table.grid(padding=(0, 2))
        grid.add_row('Wi-Fi', data.get('ssid') or t('not connected'))
        signal = data.get('signal_strength')
        if signal is not None:
            style, label = _signal_style(signal)
            grid.add_row(t('Signal'), Text(f'{signal} dBm ({label})', style))
        grid.add_row(t('Local IP'), data.get('local_ip') or '?')
        grid.add_row(t('Gateway'), data.get('gateway') or '?')
        stats = data.get('stats') or {}
        grid.add_row(t('Traffic'),
                     f"↓ {self._format_bytes(stats.get('bytes_recv', 0))}   ↑ {self._format_bytes(stats.get('bytes_sent', 0))}")
        self.console.print(grid)
        table = self._table(t('Interface'), 'IP', t('Netmask'))
        for name, info in (data.get('interfaces') or {}).items():
            table.add_row(name, info['ip'], info['netmask'])
        self.console.print(table)

    def display_dns(self, data: Dict) -> None:
        self.print_section('DNS')
        table = self._table('IP', t('Provider'), t('Response'))
        for dns in data.get('servers', []):
            ms = dns.get('response_time')
            table.add_row(dns['ip'], dns['provider'],
                          Text(f'{ms} ms', _by_limit(ms, 30, 100)) if ms is not None
                          else Text(t('no answer'), 'red'))
        self.console.print(table)
        for warning in data.get('warnings', []):
            self.print_info(warning)

    def display_performance(self, data: Dict) -> None:
        self.print_section(t('PERFORMANCE'))
        table = self._table(t('Target'), t('Average'), t('Min'), t('Max'))
        for row in data.get('latency', []):
            if row['avg_latency'] == -1:
                table.add_row(row['target'], Text(t('unreachable'), 'red'), '-', '-')
            else:
                table.add_row(row['target'], Text(f"{row['avg_latency']} ms", _by_limit(row['avg_latency'], 50, 100)),
                              f"{row['min_latency']} ms", f"{row['max_latency']} ms")
        self.console.print(table)

        unknown = t('unknown')
        grid = Table.grid(padding=(0, 2))
        jitter = data['jitter']['jitter']
        grid.add_row(t('Jitter'),
                     Text(f'{jitter} ms', _by_limit(jitter, 10, 30)) if jitter != -1 else unknown)
        loss = data['packet_loss']
        grid.add_row(t('Packet loss'),
                     Text(t('{value}%', value=loss['loss_percentage']) + f" ({loss['received']}/{loss['sent']})",
                          _by_limit(loss['loss_percentage'], 0, 2)))
        speed = data.get('bandwidth')
        for label, key in ((t('Download'), 'download_speed_mbps'),
                           (t('Upload'), 'upload_speed_mbps')):
            if speed:
                grid.add_row(label, f'{speed[key]} Mbps' if speed.get(key) else unknown)
        self.console.print(grid)

    def display_ports(self, data: Dict) -> None:
        self.print_section(t('PORT SCAN ({target})', target=data['target']))
        if not data.get('open_ports'):
            self.print_success(t('None of the scanned ports are open'))
            return
        table = self._table('Port', t('Service'), 'Risk')
        for port in data['open_ports']:
            table.add_row(str(port['port']), port['service'],
                          Text(port['risk_level'].upper(), _RISK_STYLES.get(port['risk_level'], '')))
        self.console.print(table)
        for port in data.get('dangerous_ports', []):
            self.print_danger(f"{port['port']} ({port['service']}): {port['description']}")

    def display_security(self, data: Dict) -> None:
        self.print_section(t('SECURITY'))
        score = data['score']
        style = 'green' if score >= 80 else ('yellow' if score >= 60 else 'red')
        self.console.print(Text.assemble((f' {score}/100  ', f'bold {style}'), _bar(score / 100, style)))
        for issue in data['issues']:
            risk = issue['risk_level'].lower()
            body = Text(issue['description'], 'grey70')
            body.append('\n' + t('Fix: '), 'bold green').append(issue['recommendation'], 'green')
            self.console.print(Panel(body, title=f"[{_RISK_STYLES[risk]}]{escape(issue['title'])}[/]",
                                     title_align='left', border_style=_RISK_STYLES[risk], padding=(0, 2)))
        if not data['issues']:
            self.print_success(t('No issues found'))

    def display_local_security(self, data: Dict) -> None:
        self.print_section(t('THIS PC'))
        for alert in data['arp_alerts']:
            self.print_danger(alert['description'])
        if data['arp_entries'] and not data['arp_alerts']:
            self.print_success(t('No sign of ARP spoofing'))
        for issue in data['hardening']:
            severity = {'SECURE': OK, 'WARNING': INFO}.get(issue['status'], WARNING)
            self._mark(severity, f"{t(issue['check_name'])}: {issue['description']}")
            if severity == WARNING:
                self.console.print(Text(f"   {issue['recommendation']}", 'green'))
        for connection in data['suspicious']:
            self.print_warning(f"{connection['reason']} ({connection['remote_address']}:{connection['remote_port']})")
        if data['connections'] and not data['suspicious']:
            self.print_success(t('{count} connections checked, no suspicious program', count=data['connections']))

    def display_optimization_plan(self, data: Dict) -> bool:
        """Plan of the generic optimizer, used outside Windows."""
        self.print_section(t('OPTIMIZATION PLAN'))
        table = self._table('#', t('Optimization'), t('Impact'), 'Risk')
        for number, item in enumerate(data.get('plan', []), 1):
            table.add_row(str(number), item['title'], item['impact'], item['risk'])
        self.console.print(table)
        for rec in data.get('manual_recommendations', []):
            self.print_warning(rec['issue'])
            for step in rec['steps']:
                self.console.print(Text(f'   - {step}'))
        return any(item['auto_applicable'] for item in data.get('plan', []))

    # -- history ---------------------------------------------------------- #
    def display_comparison(self, comparison: Optional[Dict]) -> None:
        self.print_section(t('COMPARISON WITH PREVIOUS SCAN'))
        if not comparison or not comparison.get('has_previous'):
            self.print_info(t('No saved scan to compare with'))
            return
        delta = comparison['delta']
        change = delta['score_change']
        self._mark(OK if change >= 0 else WARNING, t('Score change: {change:+d}', change=change))
        if delta['new_open_ports']:
            self.print_warning(t('New open ports: ')
                               + ', '.join(map(str, delta['new_open_ports'])))
        if delta['newly_closed_ports']:
            self.print_success(t('Closed ports: ')
                               + ', '.join(map(str, delta['newly_closed_ports'])))
        self.print_info(t('Previous scan: ') + delta['previous_timestamp'][:16].replace('T', ' '))

    def display_history(self, scans: List[Dict]) -> None:
        self.print_section(t('SCAN HISTORY'))
        if not scans:
            self.print_info(t('No saved scans'))
            return
        table = self._table('ID', t('Date'), t('Score'), t('Issues'))
        for scan in scans:
            score, issues = scan['security_score'], scan['total_issues']
            table.add_row(str(scan['id']), scan['timestamp'][:16].replace('T', ' '),
                          '-' if score is None else str(score), '-' if issues is None else str(issues))
        self.console.print(table)

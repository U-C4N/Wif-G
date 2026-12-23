"""Interactive menu, opened by start.bat."""
import logging
import os
import webbrowser
from dataclasses import asdict
from typing import Callable, Dict, List, Optional, Tuple

import questionary
from rich.text import Text

from . import driver_checker, i18n, snapshot, speedtest
from .app import NetworkAnalyzerEngine
from .cli import LOG_DIR, NetworkAnalyzerCLI
from .config import get_nested
from .diagnostics import NetworkDiagnostics
from .findings import INFO, Finding
from .history import ScanHistory
from .i18n import t
from .repair import list_repairs, run_repair
from .speed_optimizer import OPTIMAL, RECOMMENDED, ApplyResult, SpeedOptimizer
from .system import IS_WINDOWS, PowerShellError, is_admin, relaunch_as_admin

logger = logging.getLogger(__name__)

LOG_FILE = os.path.join(LOG_DIR, 'wifg.log')

_STYLE = questionary.Style([
    ('qmark', 'fg:#2f97ff bold'), ('question', 'bold'), ('answer', 'fg:#00d7ff bold'),
    ('pointer', 'fg:#00d7ff bold'), ('highlighted', 'fg:#00d7ff bold'), ('selected', 'fg:#5fd75f'),
])
_BACK = 'back'


class InteractiveApp:
    def __init__(self, config: Dict, config_path: Optional[str] = None):
        self._config_path = config_path
        self._engine = NetworkAnalyzerEngine(config)
        self._ui = NetworkAnalyzerCLI(self._engine)
        self._optimizer = SpeedOptimizer(
            extra_dns=get_nested(config, 'dns_analyzer', 'preferred_dns', default=[]))
        self._quit = False

    # -- main loop -------------------------------------------------------- #
    def _screens(self) -> Dict[str, Tuple[str, Callable[[], None]]]:
        screens = {
            'diagnose': (t('Find network faults'), self.diagnose),
            'speedtest': (t('Speed test'), self.speed_test),
            'speed': (t('Speed options'), self.speed_options),
            'drivers': (t('Drivers and updates'), self.drivers),
            'security': (t('Security scan'), self.security),
            'repair': (t('Repair tools'), self.repair),
            'report': (t('Reports and history'), self.reports),
            'language': (f"{t('Language')}: {i18n.LANGUAGES[i18n.get_language()]}", self.language),
        }
        if not IS_WINDOWS:
            for key in ('diagnose', 'speed', 'drivers', 'repair'):
                del screens[key]
        return screens

    def run(self, open_screen: Optional[str] = None) -> None:
        with self._ui.working(t('Reading the connection')):
            self._engine.scan_network()
        self._ui.print_banner(self._status())
        if open_screen in self._screens():
            self._open(self._screens()[open_screen][1])
        while not self._quit:
            screens = self._screens()
            self._ui.console.print()
            choice = self._select(t('What next?'), [
                *((label, key) for key, (label, _) in screens.items()), (t('Exit'), 'exit')])
            if choice in (None, 'exit'):
                return
            self._open(screens[choice][1])

    def _open(self, screen) -> None:
        """One failing screen must not close the program."""
        try:
            screen()
        except KeyboardInterrupt:
            self._ui.print_info(t('Cancelled'))
        except Exception as e:
            logger.exception("Screen failed")
            self._ui.print_danger(f'{type(e).__name__}: {e}')
            self._ui.print_info(t('Details: {path}', path=LOG_FILE))

    def _status(self) -> Text:
        network = self._engine.results.network
        parts = [network['ssid'] or t('wired or offline')]
        if network['signal_strength'] is not None:
            parts.append(f"{network['signal_strength']} dBm")
        if network['local_ip']:
            parts.append(f"{network['local_ip']} → {network['gateway'] or '?'}")
        if is_admin():
            parts.append(t('administrator'))
        return Text('  |  '.join(parts), 'bold')

    @staticmethod
    def _select(question: str, choices: List[tuple]) -> Optional[str]:
        return questionary.select(
            question, choices=[questionary.Choice(label, value=value) for label, value in choices],
            style=_STYLE, qmark='»', pointer='►', instruction=' ').ask()

    @staticmethod
    def _confirm(question: str, default: bool = True) -> bool:
        return bool(questionary.select(
            question, choices=[questionary.Choice(t('Yes'), value=True),
                               questionary.Choice(t('No'), value=False)],
            default=None if default else t('No'),
            style=_STYLE, qmark='»', pointer='►', instruction=' ').ask())

    def _elevate(self, screen: str) -> None:
        if not self._confirm(t('This needs administrator rights. Open an elevated window?')):
            return
        args = ['-i', '--open', screen, '--lang', i18n.get_language()]
        if self._config_path:
            args += ['--config', os.path.abspath(self._config_path)]
        if relaunch_as_admin(args):
            self._quit = True
        else:
            self._ui.print_warning(t('Not allowed, nothing was changed'))

    # -- screens ---------------------------------------------------------- #
    def diagnose(self) -> None:
        self._ui.print_section(t('NETWORK DIAGNOSIS'))
        findings = self._ui.run_diagnostics(NetworkDiagnostics())
        self._engine.results.diagnostics = [asdict(f) for f in findings]

    def speed_test(self) -> None:
        self._ui.print_section(t('SPEED TEST'))
        self._ui.print_info(t('Takes about 25 seconds. Uses a few hundred MB on fast lines.'))
        self._engine.record_speed(self._ui.run_speed_test(speedtest.run_speed_test))

    def speed_options(self) -> None:
        with self._ui.console.status('', spinner='line') as status:
            report = self._optimizer.analyze(lambda text: status.update(f'[cyan]{text}...[/cyan]'))
        self._ui.display_speed_options(report)
        self._engine.results.speed_options = [asdict(o) for o in report.options]

        available = [o for o in report.options if o.status != OPTIMAL]
        saved = self._optimizer.undoable()
        actions = []
        if available:
            actions.append((t('Choose and apply'), 'apply'))
        if saved:
            actions.append((t('Undo earlier changes'), 'undo'))
        if not actions:
            self._ui.print_success(t('No setting needs a change'))
            return
        action = self._select(t('Speed options'), [*actions, (t('Back'), _BACK)])
        if action == 'apply':
            self._apply(available)
        elif action == 'undo':
            self._undo(saved)

    def _checkbox(self, question: str, choices: List[questionary.Choice]) -> List[str]:
        return questionary.checkbox(
            question, choices=choices, style=_STYLE, qmark='»', pointer='►',
            instruction=t('(space: toggle, enter: confirm)')).ask() or []

    def _apply(self, available) -> None:
        chosen = self._checkbox(t('Which ones?'), [
            questionary.Choice(f'{o.title}: {o.current} → {o.target}', value=o.id, checked=o.status == RECOMMENDED)
            for o in available])
        options = [o for o in available if o.id in chosen]
        if not options:
            return
        if any(o.needs_admin for o in options) and not is_admin():
            self._elevate('speed')
            return
        with self._ui.working(t('Applying and verifying')):
            results = {o.id: self._optimizer.apply(o) for o in options}
            applied = [o for o in options if results[o.id].success]
            for option in self._optimizer.verify(applied) if applied else []:
                results[option.id] = ApplyResult(
                    option.title, False, t('the command ran but the new value did not show up'))
        self._ui.display_apply_results(list(results.values()))
        self._ui.print_info(t('Open this menu again to undo.'))

    def _undo(self, saved: Dict) -> None:
        chosen = self._checkbox(t('Which ones to undo?'), [
            questionary.Choice(f"{entry['title']} ({entry['time'].replace('T', ' ')})", value=key, checked=True)
            for key, entry in saved.items()])
        if not chosen:
            return
        if set(chosen) - {'wifi_power'} and not is_admin():
            self._elevate('speed')
            return
        with self._ui.working(t('Restoring')):
            results = [self._optimizer.undo(key) for key in chosen]
        self._ui.display_apply_results(results)

    def drivers(self) -> None:
        with self._ui.working(t('Reading drivers')):
            state = snapshot.collect()
        self._ui.display_drivers(state['adapters'])
        findings = [f for f in driver_checker.check_installed(state) if f.severity != 'ok']
        with self._ui.working(t('Searching Windows Update for drivers (10-60 s)')):
            try:
                updates = driver_checker.find_updates()
                findings += driver_checker.findings_from_updates(updates)
            except PowerShellError as e:
                updates = []
                findings.append(Finding(
                    'driver', INFO, t('Windows Update search failed, update state unknown'), str(e)[:200]))
        self._ui.display_driver_findings(findings)
        self._ui.print_info(t('Vendors sometimes publish on their own page before Windows Update.'))

        active = state['active'] or {}
        page = driver_checker.vendor_page(active.get('driver_provider'), active.get('description'),
                                          state.get('manufacturer'))
        actions = [(t('Open Windows Update drivers'), 'wu')]
        if not updates:
            actions = []
        if page:
            actions.append((t('Open the vendor page ({site})', site=page.split("/")[2]), 'vendor'))
        if not actions:
            return
        action = self._select(t('Drivers'), [*actions, (t('Back'), _BACK)])
        if action == 'wu':
            os.startfile(driver_checker.OPTIONAL_UPDATES_URI)
        elif action == 'vendor':
            webbrowser.open(page)

    def security(self) -> None:
        engine, ui = self._engine, self._ui
        with ui.working(t('Scanning network and DNS')):
            network, dns = engine.scan_network(), engine.scan_dns()
        ui.display_network(network)
        ui.display_dns(dns)
        with ui.working(t('Measuring latency and packet loss')):
            performance = engine.run_performance_tests(include_speed=False)
        ui.display_performance(performance)
        with ui.working(t('Scanning router ports')):
            ports = engine.scan_ports()
        ui.display_ports(ports)
        with ui.working(t('Checking this PC')):
            local = engine.check_local_security()
        ui.display_local_security(local)
        ui.display_security(engine.analyze_security())

    def repair(self) -> None:
        repairs = {r.id: r for r in list_repairs()}
        choice = self._select(t('Which repair?'), [
            *((f'{r.title}  -  {r.when}', r.id) for r in repairs.values()), (t('Back'), _BACK)])
        if choice not in repairs:
            return
        repair = repairs[choice]
        if repair.needs_admin and not is_admin():
            self._elevate('repair')
            return
        if repair.needs_restart and not self._confirm(
                t('{title}: continue? A restart is needed.', title=repair.title), default=False):
            return
        with self._ui.working(repair.title):
            result = run_repair(repair)
        self._ui.display_apply_results([result])

    def language(self) -> None:
        choice = self._select(t('Language'), [
            *((name, code) for code, name in i18n.LANGUAGES.items()), (t('Back'), _BACK)])
        if choice in (None, _BACK, i18n.get_language()):
            return
        i18n.set_language(choice)
        i18n.save_language(choice)
        self._engine.forget_translated_results()
        self._ui.print_banner(self._status())

    def _complete_for_report(self) -> None:
        """Offer to run the checks the report would otherwise lack."""
        results, screens = self._engine.results, self._screens()
        done = {
            'speedtest': (results.performance or {}).get('bandwidth', {}).get('download_speed_mbps'),
            'diagnose': results.diagnostics,
            'security': results.security,
        }
        missing = [screens[key] for key, result in done.items() if key in screens and not result]
        if missing and self._confirm(t(
                'The report has no results yet for: {checks}. Run them now? It takes about a minute.',
                checks=', '.join(label for label, _ in missing))):
            for _, screen in missing:
                self._open(screen)

    def reports(self) -> None:
        action = self._select(t('Reports and history'), [
            (t('Create and open an HTML report'), 'html'),
            (t('Create and open a PDF report'), 'pdf'),
            (t('Export JSON'), 'json'),
            (t('Save scan to history'), 'save'),
            (t('Show history'), 'history'),
            (t('Back'), _BACK)])
        if action in ('html', 'pdf', 'json'):
            self._complete_for_report()
            path = os.path.abspath(self._engine.export_report(format=action))
            self._ui.print_success(path)
            if action != 'json' and IS_WINDOWS:
                os.startfile(path)
        elif action == 'save':
            self._ui.print_success(t('Saved, ID: ') + str(self._engine.save_to_history()))
        elif action == 'history':
            self._ui.display_history(ScanHistory().list_scans())

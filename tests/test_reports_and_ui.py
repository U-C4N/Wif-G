import io

import pytest
from rich.console import Console

from src.network_analyzer import i18n
from src.network_analyzer.app import NetworkAnalyzerEngine
from src.network_analyzer.cli import NetworkAnalyzerCLI
from src.network_analyzer.config import load_config
from src.network_analyzer.findings import WARNING, Finding
from src.network_analyzer.report_exporter import ReportExporter
from src.network_analyzer.speedtest import SpeedResult
from src.network_analyzer.tui import InteractiveApp

HOSTILE_SSID = '<script>alert(1)</script>'


@pytest.fixture
def exporter(tmp_path):
    exporter = ReportExporter(str(tmp_path))
    exporter.set_data('network', {'ssid': HOSTILE_SSID, 'signal_strength': None, 'local_ip': None, 'gateway': None})
    exporter.set_data('security', {'score': 90, 'summary': {}, 'issues': []})
    exporter.set_data('diagnostics', [
        {'area': 'wifi', 'severity': 'warning', 'title': HOSTILE_SSID, 'detail': 'a & b', 'fix': ''}])
    return exporter


@pytest.fixture
def screen():
    output = io.StringIO()
    return NetworkAnalyzerCLI(None, Console(file=output, width=120, highlight=False)), output


def test_network_names_cannot_inject_html(exporter):
    with open(exporter.export_html(), encoding='utf-8') as f:
        html = f.read()
    assert '<script>' not in html
    assert '&lt;script&gt;' in html
    assert 'None' not in html


def test_pdf_survives_markup_in_names(exporter):
    with open(exporter.export_pdf(), 'rb') as f:
        assert f.read(5) == b'%PDF-'


def test_network_names_cannot_inject_terminal_markup(screen):
    ui, output = screen
    ui.display_findings([Finding('wifi', WARNING, '[bold]x[/nope]', '[red]y')])
    assert '[bold]x[/nope]' in output.getvalue()
    assert '[red]y' in output.getvalue()


def test_unreachable_speed_server_is_not_zero_mbps(screen):
    ui, output = screen
    ui.display_speed(SpeedResult(None, None, None, None, 0, 1.0))
    assert 'unreachable' in output.getvalue()
    assert 'Mbps' not in output.getvalue()


def test_turkish_interface(screen):
    ui, output = screen
    i18n.set_language('tr')
    try:
        ui.display_history([])
    finally:
        i18n.set_language('en')
    assert 'TARAMA GEÇMİŞİ' in output.getvalue()


def test_compare_uses_the_current_scan(tmp_path):
    """It used to compare the two newest saved scans and ignore the current one."""
    db = str(tmp_path / 'history.db')
    engine = NetworkAnalyzerEngine(load_config())
    assert engine.compare_with_last_saved(db)['has_previous'] is False
    engine.results.security = {'score': 60, 'summary': {'total_issues': 2}, 'issues': []}
    engine.save_to_history(db)
    engine.results.security = {'score': 90, 'summary': {'total_issues': 0}, 'issues': []}
    assert engine.compare_with_last_saved(db)['delta']['score_change'] == 30


@pytest.mark.parametrize('width', [80, 110, 160])
def test_step_list_keeps_one_line_per_step(width):
    class Runner:
        def steps(self):
            return [('Windows Update driver search', None)] * 3

        def run(self):
            for index in range(3):
                yield index, '', [Finding('driver', WARNING, 'A long network driver title ' * 5)]

    output = io.StringIO()
    NetworkAnalyzerCLI(None, Console(file=output, width=width)).run_diagnostics(Runner())
    lines = [line for line in output.getvalue().splitlines() if 'Windows Update driver search' in line]
    assert len(lines) == 3
    assert all(line.rstrip().endswith('0.0 s') for line in lines)


def test_pdf_and_html_work_in_every_language(tmp_path, exporter):
    exporter.set_data('performance', {'bandwidth': {
        'download_speed_mbps': 93.4, 'upload_speed_mbps': 18.2, 'idle_latency_ms': 6.0, 'loaded_latency_ms': None,
        'server': 'Cloudflare'}})
    try:
        for language in i18n.LANGUAGES:
            i18n.set_language(language)
            with open(exporter.export_html(), encoding='utf-8') as f:
                html = f.read()
            assert f'<html lang="{language}">' in html
            assert '93.4' in html
            with open(exporter.export_pdf(), 'rb') as f:
                assert f.read(5) == b'%PDF-'
    finally:
        i18n.set_language('en')


@pytest.mark.parametrize('bandwidth, text', [
    (None, 'Speed was not measured'),
    ({'download_speed_mbps': 0, 'upload_speed_mbps': 0}, 'No test server answered'),
])
def test_report_says_why_the_speed_is_missing(exporter, bandwidth, text):
    exporter.set_data('performance', {'bandwidth': bandwidth} if bandwidth else None)
    with open(exporter.export_html(), encoding='utf-8') as f:
        assert text in f.read()


def test_empty_report_can_be_exported(tmp_path):
    exporter = ReportExporter(str(tmp_path))
    for path in (exporter.export_html(), exporter.export_pdf(), exporter.export_json()):
        with open(path, 'rb') as f:
            assert f.read()


@pytest.fixture
def app(monkeypatch, tmp_path):
    monkeypatch.delenv('WIFG_LANG', raising=False)
    monkeypatch.setattr(i18n, 'SETTINGS_PATH', str(tmp_path / 'settings.json'))
    app = InteractiveApp(load_config())
    app._ui.console = Console(file=io.StringIO(), width=120, highlight=False)
    app._engine.results.network = {'ssid': 'Home', 'signal_strength': -50, 'local_ip': '10.0.0.2', 'gateway': '10.0.0.1'}
    yield app
    i18n.set_language('en')


def test_language_menu_switches_and_remembers(app, monkeypatch):
    app._engine.results.security = {'score': 90, 'summary': {}, 'issues': []}
    monkeypatch.setattr(app, '_select', lambda question, choices: 'tr')
    app.language()
    assert app._screens()['language'][0] == 'Dil: Türkçe'
    assert i18n.preferred_language() == 'tr'
    assert app._engine.results.security is None, 'English sentences must not end up in a Turkish report'
    assert app._engine.results.network


def test_report_runs_the_missing_checks_first(app, monkeypatch):
    ran = []
    for name in ('speed_test', 'diagnose', 'security'):
        monkeypatch.setattr(app, name, lambda name=name: ran.append(name))
    app._engine.results.diagnostics = [{'area': 'wifi'}]
    monkeypatch.setattr(app, '_confirm', lambda question: True)
    app._complete_for_report()
    assert ran == ['speed_test', 'security']


def test_report_is_not_held_up_when_nothing_is_missing(app, monkeypatch):
    results = app._engine.results
    results.diagnostics, results.security = [{'area': 'wifi'}], {'score': 90}
    results.performance = {'bandwidth': {'download_speed_mbps': 90.0}}
    monkeypatch.setattr(app, '_confirm', lambda question: pytest.fail('asked without need'))
    app._complete_for_report()

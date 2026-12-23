import pytest

from src.network_analyzer import diagnostics, icmp, wlan
from src.network_analyzer.diagnostics import NetworkDiagnostics, verdict
from src.network_analyzer.findings import CRITICAL, INFO, OK, WARNING, Finding
from src.network_analyzer.icmp import PingStats
from src.network_analyzer.system import PowerShellError

ADAPTER = {'index': 1, 'media': 'Native 802.11', 'description': 'Wi-Fi card', 'speed_bps': 1_200_000_000,
           'hardware': True, 'status': 'Up'}


@pytest.fixture
def checks():
    runner = NetworkDiagnostics(check_driver_updates=False)
    runner.state = {'active': ADAPTER, 'gateway': '192.168.1.1', 'dns': ['192.168.1.1'], 'adapters': [ADAPTER]}
    return runner


def answer(monkeypatch, replies):
    """replies: address -> list of round trip times out of 20 probes."""
    monkeypatch.setattr(icmp, 'ping_series', lambda ip, *a, **k: PingStats(ip, 20, replies.get(ip, [])))


def test_loss_to_the_router_is_blamed_on_home(checks, monkeypatch):
    answer(monkeypatch, {'192.168.1.1': [3.0] * 15, '1.1.1.1': [12.0] * 15, '8.8.8.8': [12.0] * 15})
    gateway = checks.check_gateway()
    internet = checks.check_internet()
    assert gateway[0].severity == CRITICAL
    assert verdict(gateway + internet) == (CRITICAL, 'The fault is between this PC and the router')
    assert 'router link problem first' in internet[0].fix


def test_loss_behind_a_clean_router_is_blamed_on_the_line(checks, monkeypatch):
    answer(monkeypatch, {'192.168.1.1': [3.0] * 20, '1.1.1.1': [12.0] * 16, '8.8.8.8': [12.0] * 15})
    found = checks.check_gateway() + checks.check_internet()
    assert verdict(found) == (CRITICAL, 'The fault is on the line or in the router')


def test_one_silent_target_is_not_an_outage(checks, monkeypatch):
    answer(monkeypatch, {'8.8.8.8': [12.0] * 20})
    assert checks.check_internet()[0].severity == OK


def test_blocked_ping_is_not_an_outage(checks, monkeypatch):
    monkeypatch.setattr(diagnostics, '_tcp_reachable', lambda *a, **k: True)
    assert checks.check_internet()[0].severity == INFO


def test_no_internet(checks, monkeypatch):
    monkeypatch.setattr(diagnostics, '_tcp_reachable', lambda *a, **k: False)
    assert checks.check_internet()[0].severity == CRITICAL


def test_dead_dns_server(checks, monkeypatch):
    monkeypatch.setattr(diagnostics, 'query_dns', lambda *a: None)
    found = checks.check_dns()
    assert verdict(found) == (CRITICAL, 'The fault is the DNS server')


def test_no_address_from_the_router(checks, monkeypatch):
    state = {**checks.state, 'active': None, 'addresses': [{'index': 1, 'ip': '169.254.10.2'}]}
    monkeypatch.setattr(diagnostics.snapshot, 'collect', lambda: state)
    assert 'DHCP' in checks.check_adapter()[0].title


@pytest.mark.parametrize('rssi, band, severity', [
    (-55, '5GHz', OK), (-75, '5GHz', WARNING), (-85, '5GHz', CRITICAL), (-50, '2.4GHz', WARNING)])
def test_wifi_quality(checks, monkeypatch, rssi, band, severity):
    link = wlan.WifiConnection('Wi-Fi', 'Home', 'aa', rssi, 80, 36, band, '802.11ax', 1200, 1200)
    monkeypatch.setattr(wlan, 'current_connection', lambda: link)
    assert checks.check_wifi()[0].severity == severity


def test_failed_checks_never_look_like_a_healthy_network(monkeypatch):
    def broken():
        raise PowerShellError('no answer')

    monkeypatch.setattr(diagnostics.snapshot, 'collect', broken)
    monkeypatch.setattr(diagnostics.event_log, 'read_events', broken)
    runner = NetworkDiagnostics(check_driver_updates=False)
    assert len(list(runner.run())) == len(runner.steps())
    assert verdict(runner.findings) == (WARNING, 'Some checks could not run, the result is incomplete')


def test_live_fault_outranks_old_log_entries():
    found = [Finding('history', WARNING, 'old'), Finding('dns', WARNING, 'now')]
    assert verdict(found)[1] == 'The fault is the DNS server'
    assert verdict([Finding('lan', OK, 'fine')])[0] == OK

import json

import pytest

from src.network_analyzer import speed_optimizer as so
from src.network_analyzer.dns_analyzer import DNSBenchmark
from src.network_analyzer.system import PowerShellError
from src.network_analyzer.wlan import WifiConnection

GUID = '{69997302-4721-4DC3-8959-11CF4F1DFBC8}'
BAND = {'keyword': 'RoamingPreferredBandType', 'value': '0', 'valid': ['0', '1', '2'],
        'labels': ['1. Tercih yok', '2. 2,4 GHz bant Tercih Et', '3. 5 GHz bant Tercih Et']}


@pytest.fixture
def state():
    return {'active': {'guid': GUID, 'media': 'Native 802.11'}, 'dns': ['192.168.1.1'], 'dns_static': '',
            'dns_static_v6': '', 'mtu': 1500, 'tcp_autotuning': 'Normal',
            'offload': {'rss': 'Enabled', 'rsc': 'Enabled'}, 'delivery_mode': 'Lan', 'delivery_policy': None,
            'wifi_power': {'ac': 0, 'dc': 2}, 'properties': [BAND], 'adapters': []}


@pytest.fixture
def scripts(monkeypatch):
    """Collect the PowerShell scripts instead of running them."""
    sent = []
    monkeypatch.setattr(so, 'powershell_json', lambda script, timeout=0: sent.append(script))
    monkeypatch.setattr(so, 'is_admin', lambda: True)
    return sent


@pytest.fixture
def optimizer(tmp_path):
    return so.SpeedOptimizer(str(tmp_path / 'home' / 'backup.json'))


def race(current, cloudflare):
    return [DNSBenchmark('192.168.1.1', 'Current', current, 0, 9), DNSBenchmark('1.1.1.1', 'Cloudflare', cloudflare, 0, 9)]


# -- choosing --------------------------------------------------------------- #
@pytest.mark.parametrize('current, cloudflare, status', [
    (40.0, 10.0, so.RECOMMENDED), (12.0, 10.0, so.OPTIMAL), (5.0, 9.0, so.OPTIMAL), (None, 30.0, so.RECOMMENDED)])
def test_dns_is_recommended_only_when_clearly_faster(state, current, cloudflare, status):
    assert so._dns_option(state, race(current, cloudflare)).status == status


def test_healthy_settings_are_left_alone(state):
    assert {o.id: o.status for o in so._system_options(state, 1500)} == dict.fromkeys(
        ('tcp_autotuning', 'offload', 'mtu', 'delivery'), so.OPTIMAL)


def test_harmful_settings_are_found(state):
    state.update(tcp_autotuning='Disabled', delivery_mode='Internet', offload={'rss': 'Disabled', 'rsc': 'Enabled'})
    options = {o.id: o.status for o in so._system_options(state, 1492)}
    assert options == {'tcp_autotuning': so.RECOMMENDED, 'offload': so.RECOMMENDED,
                       'mtu': so.OPTIONAL, 'delivery': so.RECOMMENDED}


def test_localized_band_labels(state):
    link = WifiConnection('Wi-Fi', 'Home', 'aa', -60, 80, 44, '5GHz', 'ax', 1, 1)
    option = so._wifi_options(state, link, [])[0]
    assert (option.id, option.value['value']) == ('wifi_band', '2')


# -- the backup file cannot smuggle in commands ----------------------------- #
@pytest.mark.parametrize('option_id, value', [
    ('dns', {'guid': "x'; calc; '", 'v4': ['1.1.1.1']}),
    ('mtu', {'guid': GUID, 'mtu': '1500; calc'}),
    ('wifi_band', {'guid': GUID, 'keyword': "a'; calc", 'value': '1'}),
    ('wifi_band', {'guid': GUID, 'keyword': 'Band', 'value': "1'; calc"}),
    ('tcp_autotuning', 'normal; calc'),
    ('wifi_power', {'ac': '0; calc', 'dc': 0}),
    ('delivery', '1; calc'),
])
def test_tampered_backup_is_refused(optimizer, scripts, option_id, value):
    optimizer._save_backup({option_id: {'title': 'x', 'value': value, 'time': '2026-12-22T10:00:00'}})
    assert optimizer.undo(option_id).success is False
    assert scripts == []


def test_tampered_dns_addresses_are_dropped():
    script = so._set_dns({'guid': GUID, 'v4': ["1.1.1.1'; calc"], 'v6': ["::1'; calc"]})
    assert 'calc' not in script


def test_unknown_backup_entries_are_ignored(optimizer):
    optimizer._save_backup({'command': {'value': 'calc'}})
    assert optimizer.undoable() == {}


# -- apply, verify, undo ---------------------------------------------------- #
def mtu_option(old=1500):
    return so.SpeedOption('mtu', 'MTU', '', str(old), '1492', so.OPTIONAL,
                          value={'guid': GUID, 'mtu': 1492}, old_value={'guid': GUID, 'mtu': old})


def test_undo_returns_to_the_first_value(optimizer, scripts):
    assert optimizer.apply(mtu_option(1500)).success
    assert optimizer.apply(mtu_option(1400)).success
    assert optimizer.undo('mtu').success
    assert 'mtu=1492' in scripts[0] and 'mtu=1500' in scripts[-1]
    assert optimizer.undoable() == {}


def test_failed_change_leaves_nothing_to_undo(optimizer, monkeypatch):
    def fail(*args, **kwargs):
        raise PowerShellError('Access denied\nmore')

    monkeypatch.setattr(so, 'is_admin', lambda: True)
    monkeypatch.setattr(so, 'powershell_json', fail)
    result = optimizer.apply(mtu_option())
    assert (result.success, result.message) == (False, 'Access denied')
    assert optimizer.undoable() == {}


def test_failed_undo_can_be_retried(optimizer, scripts, monkeypatch):
    optimizer.apply(mtu_option())

    def fail(*args, **kwargs):
        raise PowerShellError('busy')

    monkeypatch.setattr(so, 'powershell_json', fail)
    assert optimizer.undo('mtu').success is False
    assert 'mtu' in optimizer.undoable()


def test_admin_rights_are_required(optimizer, scripts, monkeypatch):
    monkeypatch.setattr(so, 'is_admin', lambda: False)
    assert optimizer.apply(mtu_option()).success is False
    assert scripts == []


def test_verify_finds_settings_that_did_not_change(optimizer, state, monkeypatch):
    state['mtu'] = 1492
    monkeypatch.setattr(so.snapshot, 'collect', lambda: state)
    power = so._wifi_power_option(state)
    assert optimizer.verify([mtu_option(), power]) == [power]


def test_backup_stores_values_not_commands(optimizer, scripts):
    optimizer.apply(mtu_option())
    with open(optimizer._backup_path, encoding='utf-8') as f:
        assert json.load(f)['mtu']['value'] == {'guid': GUID, 'mtu': 1500}

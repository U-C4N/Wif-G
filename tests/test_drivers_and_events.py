import json
from datetime import date
from unittest.mock import MagicMock

import pytest

from src.network_analyzer import driver_checker, system
from src.network_analyzer.event_log import findings_from_events
from src.network_analyzer.findings import CRITICAL, INFO, OK, WARNING

UPDATE = {'title': 'Intel - Net - 99.1', 'device_class': 'Networking', 'model': 'BE200', 'provider': 'Intel',
          'date': '2026-12-01', 'installed_version': '24.90.0.3', 'installed_date': '2026-10-25', 'hidden': False}


# -- driver updates --------------------------------------------------------- #
def test_network_updates_come_first(monkeypatch):
    audio = {**UPDATE, 'title': 'Audio', 'device_class': 'Sound'}
    monkeypatch.setattr(driver_checker, 'powershell_json', lambda *a, **k: {'updates': [audio, UPDATE]})
    updates = driver_checker.find_updates()
    assert [u.title for u in updates] == ['Intel - Net - 99.1', 'Audio']
    found = driver_checker.findings_from_updates(updates)
    assert [f.severity for f in found] == [WARNING, INFO]
    assert '24.90.0.3' in found[0].detail


def test_single_update_collapsed_by_powershell(monkeypatch):
    monkeypatch.setattr(driver_checker, 'powershell_json', lambda *a, **k: {'updates': UPDATE})
    assert len(driver_checker.find_updates()) == 1


def test_hidden_updates_are_not_advertised(monkeypatch):
    monkeypatch.setattr(driver_checker, 'powershell_json', lambda *a, **k: {'updates': [{**UPDATE, 'hidden': True}]})
    assert driver_checker.findings_from_updates(driver_checker.find_updates())[0].severity == OK


def test_failed_search_is_not_reported_as_up_to_date(monkeypatch):
    def fail(*args, **kwargs):
        raise system.PowerShellError('0x8024402C')

    monkeypatch.setattr(driver_checker, 'powershell_json', fail)
    with pytest.raises(system.PowerShellError):
        driver_checker.find_updates()


# -- installed drivers ------------------------------------------------------ #
def adapter(**changes):
    return {'description': 'Card', 'driver_version': '1.0', 'driver_date': '2026-01-01',
            'driver_provider': 'Intel', 'device_id': 'A', **changes}


def test_driver_age():
    today = date(2026, 12, 22)
    assert driver_checker.driver_age_days(adapter(driver_date='2026-12-12'), today) == 10
    # Drivers that ship with Windows all carry the date 2006-06-21.
    assert driver_checker.driver_age_days(adapter(driver_provider='Microsoft', driver_date='2006-06-21')) is None
    assert driver_checker.driver_age_days(adapter(driver_date='')) is None


def test_old_and_faulty_drivers_are_reported():
    state = {'adapters': [adapter(driver_date='2019-01-01')], 'driver_policy_blocked': False, 'manufacturer': 'ASUS',
             'problem_devices': [
                 {'code': 43, 'device_class': 'Net', 'name': 'Wi-Fi card', 'device_id': 'B'},
                 {'code': 45, 'device_class': 'USB', 'name': 'Unplugged stick', 'device_id': 'C'}]}
    found = driver_checker.check_installed(state)
    assert [f.severity for f in found] == [CRITICAL, WARNING]
    assert 'intel.com' in found[1].fix


# -- PowerShell answers ----------------------------------------------------- #
def test_missing_powershell_values_become_none(monkeypatch):
    monkeypatch.setattr(system, 'IS_WINDOWS', True)
    answer = MagicMock(returncode=0, stdout=json.dumps({'a': {}, 'b': 1, 'c': []}))
    monkeypatch.setattr(system.subprocess, 'run', lambda *a, **k: answer)
    assert system.powershell_json('x') == {'a': None, 'b': 1, 'c': []}


# -- event log -------------------------------------------------------------- #
def event(kind, count=1, name='Home', reason='x', code='0', last='2026-12-20T10:00:00'):
    return {'kind': kind, 'count': count, 'name': name, 'reason': reason, 'code': code, 'last': last}


def findings(*groups, unreadable=(), ssid=None):
    return findings_from_events({'groups': list(groups), 'unreadable': list(unreadable)}, ssid)


def test_reasons_of_one_network_are_merged():
    found = findings(event('wlan_8002', 2, reason='no signal.'),
                     event('wlan_8002', 3, reason='driver', last='2026-12-21T09:30:00'))
    assert len(found) == 1
    assert found[0].severity == WARNING
    assert found[0].detail == '5 times, last: 2026-12-21 09:30\nno signal (2); driver (3)'


def test_disconnects_by_the_user_are_ignored():
    assert findings(event('wlan_8003', 9, code='1')) == []
    assert findings(event('wlan_8003', 2))[0].severity == INFO
    assert findings(event('wlan_8003', 9))[0].severity == WARNING


def test_advice_depends_on_the_current_network():
    assert 'connected now' in findings(event('wlan_8002'), ssid='Home')[0].fix
    assert 'forget it' in findings(event('wlan_8002'), ssid='Office')[0].fix


@pytest.mark.parametrize('kind, severity', [
    ('system_4199', CRITICAL), ('system_4231', WARNING), ('system_1014', INFO), ('system_10317', WARNING),
    ('system_10400', WARNING), ('system_10003', WARNING), ('dhcp', INFO), ('driver_error', WARNING),
    ('link_down', INFO)])
def test_every_event_kind_has_a_text(kind, severity):
    assert findings(event(kind))[0].severity == severity


def test_unreadable_log_is_mentioned():
    assert 'WLAN' in findings(unreadable=['WLAN'])[0].title

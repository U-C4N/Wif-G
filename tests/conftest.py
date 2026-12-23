"""Keep the test suite away from the real machine and network.

Some code under test changes DNS, TCP and registry settings. Without this
guard, a test that forgot a mock would do that to the developer's PC.
"""
import subprocess

import pytest

from src.network_analyzer import icmp, wlan
from src.network_analyzer.optimizer import NetworkOptimizer


@pytest.fixture(autouse=True)
def isolated_system(monkeypatch):
    def blocked(cmd, *args, **kwargs):
        raise FileNotFoundError(f'blocked in tests: {cmd}')

    monkeypatch.setattr(subprocess, 'run', blocked)
    monkeypatch.setattr(wlan, 'current_connection', lambda: None)
    monkeypatch.setattr(wlan, 'scan_networks', lambda rescan=True: [])
    monkeypatch.setattr(icmp, 'ping', lambda *args, **kwargs: icmp.PingReply(False, icmp.IP_REQ_TIMED_OUT, None))
    monkeypatch.setattr(icmp, 'ping_series',
                        lambda address, count=10, interval=0.1, timeout_ms=1000: icmp.PingStats(address, count, []))
    monkeypatch.setattr(NetworkOptimizer, '_optimize_nagle_windows', lambda self: None)

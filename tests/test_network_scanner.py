import socket
from unittest.mock import patch, MagicMock
import pytest

from src.network_analyzer.network_scanner import NetworkScanner


@pytest.fixture
def scanner():
    return NetworkScanner()


class TestNetworkScanner:
    @patch('src.network_analyzer.network_scanner.psutil')
    def test_scan_interfaces_skips_disconnected(self, mock_psutil, scanner):
        def address(ip):
            return MagicMock(family=socket.AF_INET, address=ip, netmask='255.255.255.0', broadcast=None)

        mock_psutil.net_if_stats.return_value = {'Wi-Fi': MagicMock(isup=True), 'Ethernet': MagicMock(isup=False)}
        mock_psutil.net_if_addrs.return_value = {
            'Wi-Fi': [address('192.168.1.100')], 'Ethernet': [address('169.254.1.1')]}

        scanner._scan_interfaces()

        assert list(scanner.interfaces) == ['Wi-Fi']
        assert scanner.interfaces['Wi-Fi']['ip'] == '192.168.1.100'

    def test_local_ip_comes_from_the_routing_table(self, scanner):
        """A virtual adapter (WSL, Hyper-V) used to win because it was listed last."""
        with patch('src.network_analyzer.network_scanner.socket.socket') as mock_socket:
            mock_socket.return_value.__enter__.return_value.getsockname.return_value = ('192.168.1.167', 50000)
            assert scanner._detect_local_ip() == '192.168.1.167'

    @patch('src.network_analyzer.network_scanner.subprocess.run')
    def test_scan_gateway_windows_prefers_lowest_metric(self, mock_run, scanner):
        scanner._is_windows = True
        mock_run.return_value = MagicMock(stdout=(
            'Etkin Yollar:\n'
            '          0.0.0.0          0.0.0.0      10.0.0.1       10.0.0.5     50\n'
            '          0.0.0.0          0.0.0.0      192.168.1.1    192.168.1.167     35\n'))
        scanner._scan_gateway()
        assert scanner.gateway == '192.168.1.1'

    @patch('src.network_analyzer.network_scanner.subprocess.run')
    def test_scan_gateway_linux(self, mock_run, scanner):
        scanner._is_windows = False
        mock_run.return_value = MagicMock(stdout='default via 192.168.1.1 dev wlan0 proto dhcp metric 600\n')
        scanner._scan_gateway()
        assert scanner.gateway == '192.168.1.1'

    @patch('src.network_analyzer.network_scanner.subprocess.run')
    def test_scan_gateway_no_default(self, mock_run, scanner):
        mock_run.return_value = MagicMock(stdout='')
        scanner._scan_gateway()
        assert scanner.gateway is None

    def test_wifi_info_uses_measured_dbm(self, scanner):
        scanner._is_windows = True
        link = MagicMock(ssid='MyWiFi', rssi=-66)
        with patch('src.network_analyzer.network_scanner.wlan.current_connection', return_value=link):
            scanner._scan_wifi_info()
        assert (scanner.ssid, scanner.signal_strength) == ('MyWiFi', -66)

    @pytest.mark.parametrize('ip, external', [
        ('8.8.8.8', True), ('192.168.1.5', False), ('172.20.0.1', False), ('172.40.0.1', True),
        ('fe80::1%14', False), ('fd00::1', False), ('2606:4700:4700::1111', True), ('0.0.0.0', False)])
    def test_is_external_ip(self, ip, external):
        assert NetworkScanner._is_external_ip(ip) is external

    @patch('src.network_analyzer.network_scanner.platform')
    @patch('src.network_analyzer.network_scanner.subprocess.run')
    def test_scan_wifi_info_windows(self, mock_run, mock_platform, scanner):
        scanner._is_windows = True
        mock_run.return_value = MagicMock(
            stdout='    SSID            : MyWiFi\n    Signal          : 85%\n',
            returncode=0
        )

        scanner._scan_wifi_info()

        assert scanner.ssid == 'MyWiFi'
        assert scanner.signal_strength is not None

    @patch('src.network_analyzer.network_scanner.subprocess.run')
    def test_scan_wifi_info_linux_iwconfig(self, mock_run, scanner):
        scanner._is_windows = False
        mock_run.return_value = MagicMock(
            stdout='wlan0     IEEE 802.11  ESSID:"TestNetwork"  Signal level=-45 dBm',
            stderr='',
            returncode=0
        )

        scanner._scan_wifi_info()

        assert scanner.ssid == 'TestNetwork'
        assert scanner.signal_strength == -45

    @patch('src.network_analyzer.network_scanner.subprocess.run')
    def test_scan_wifi_info_fallback_nmcli(self, mock_run, scanner):
        scanner._is_windows = False
        mock_run.side_effect = [
            FileNotFoundError(),  # iwconfig fails
            MagicMock(stdout='yes:HomeWiFi:72\n', returncode=0),  # nmcli succeeds
        ]

        scanner._scan_wifi_info()

        assert scanner.ssid == 'HomeWiFi'
        assert scanner.signal_strength == -64  # 72 percent, not 72 dBm

    @patch('src.network_analyzer.network_scanner.psutil')
    def test_get_network_stats(self, mock_psutil, scanner):
        mock_stats = MagicMock()
        mock_stats.bytes_sent = 1000
        mock_stats.bytes_recv = 2000
        mock_stats.packets_sent = 10
        mock_stats.packets_recv = 20
        mock_stats.errin = 0
        mock_stats.errout = 0
        mock_stats.dropin = 0
        mock_stats.dropout = 0
        mock_psutil.net_io_counters.return_value = mock_stats

        stats = scanner.get_network_stats()

        assert stats['bytes_sent'] == 1000
        assert stats['bytes_recv'] == 2000
        assert stats['errors_in'] == 0

    @patch('src.network_analyzer.network_scanner.psutil')
    def test_get_active_connections(self, mock_psutil, scanner):
        mock_conn = MagicMock()
        mock_conn.status = 'ESTABLISHED'
        mock_conn.laddr = MagicMock(ip='192.168.1.100', port=54321)
        mock_conn.raddr = MagicMock(ip='8.8.8.8', port=443)
        mock_conn.pid = 1234
        mock_psutil.net_connections.return_value = [mock_conn]

        connections = scanner.get_active_connections()

        assert len(connections) == 1
        assert connections[0]['remote_address'] == '8.8.8.8:443'

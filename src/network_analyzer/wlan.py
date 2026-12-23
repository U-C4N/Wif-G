"""Wi-Fi state straight from the Windows WLAN API.

netsh prints localized labels and a stale network list; the API returns
numbers, and it can be asked to rescan first.
"""
import ctypes
import logging
import time
from ctypes import wintypes
from dataclasses import dataclass
from typing import List, Optional

from .system import IS_WINDOWS

logger = logging.getLogger(__name__)

ERROR_ACCESS_DENIED = 5
_OPCODE_CURRENT_CONNECTION = 7
_OPCODE_CHANNEL = 8
_OPCODE_RSSI = 0x10000102
_STATE_CONNECTED = 1
_ANY_BSS_TYPE = 3
_SCAN_WAIT_SECONDS = 4

_PHY_NAMES = {4: 'Wi-Fi 1 (802.11a)', 5: 'Wi-Fi 1 (802.11b)', 6: 'Wi-Fi 3 (802.11g)',
              7: 'Wi-Fi 4 (802.11n)', 8: 'Wi-Fi 5 (802.11ac)', 10: 'Wi-Fi 6 (802.11ax)',
              11: 'Wi-Fi 7 (802.11be)'}


class WlanAccessDenied(RuntimeError):
    """Windows location permission is off, so Wi-Fi details are hidden."""


@dataclass
class WifiConnection:
    interface: str
    ssid: str
    bssid: str
    rssi: Optional[int]
    quality: int
    channel: Optional[int]
    band: Optional[str]
    phy: str
    rx_mbps: float
    tx_mbps: float


@dataclass
class WifiNetwork:
    ssid: str
    bssid: str
    rssi: int
    quality: int
    channel: int
    band: str


def channel_from_frequency(mhz: int) -> tuple:
    """Return (band, channel) for a centre frequency in MHz."""
    if mhz == 2484:
        return '2.4GHz', 14
    if mhz < 2500:
        return '2.4GHz', (mhz - 2407) // 5
    if mhz >= 5955:
        return '6GHz', (mhz - 5950) // 5
    return '5GHz', (mhz - 5000) // 5


class _Guid(ctypes.Structure):
    _fields_ = [('d1', wintypes.DWORD), ('d2', wintypes.WORD), ('d3', wintypes.WORD),
                ('d4', ctypes.c_ubyte * 8)]


class _InterfaceInfo(ctypes.Structure):
    _fields_ = [('guid', _Guid), ('description', ctypes.c_wchar * 256),
                ('state', ctypes.c_uint)]


class _InterfaceList(ctypes.Structure):
    _fields_ = [('count', wintypes.DWORD), ('index', wintypes.DWORD),
                ('items', _InterfaceInfo * 1)]


class _Ssid(ctypes.Structure):
    _fields_ = [('length', ctypes.c_ulong), ('value', ctypes.c_char * 32)]

    def text(self) -> str:
        raw = ctypes.string_at(ctypes.addressof(self) + _Ssid.value.offset, min(self.length, 32))
        return raw.decode('utf-8', 'replace')


class _Association(ctypes.Structure):
    _fields_ = [('ssid', _Ssid), ('bss_type', ctypes.c_uint), ('bssid', ctypes.c_ubyte * 6),
                ('phy_type', ctypes.c_uint), ('phy_index', ctypes.c_ulong),
                ('quality', ctypes.c_ulong), ('rx_rate', ctypes.c_ulong),
                ('tx_rate', ctypes.c_ulong)]


class _Connection(ctypes.Structure):
    _fields_ = [('state', ctypes.c_uint), ('mode', ctypes.c_uint),
                ('profile', ctypes.c_wchar * 256), ('association', _Association)]


class _RateSet(ctypes.Structure):
    _fields_ = [('length', ctypes.c_ulong), ('rates', ctypes.c_ushort * 126)]


class _BssEntry(ctypes.Structure):
    _fields_ = [('ssid', _Ssid), ('phy_id', ctypes.c_ulong), ('bssid', ctypes.c_ubyte * 6),
                ('bss_type', ctypes.c_uint), ('phy_type', ctypes.c_uint),
                ('rssi', ctypes.c_long), ('quality', ctypes.c_ulong),
                ('in_reg_domain', ctypes.c_ubyte), ('beacon_period', ctypes.c_ushort),
                ('timestamp', ctypes.c_ulonglong), ('host_timestamp', ctypes.c_ulonglong),
                ('capability', ctypes.c_ushort), ('frequency_khz', ctypes.c_ulong),
                ('rate_set', _RateSet), ('ie_offset', ctypes.c_ulong), ('ie_size', ctypes.c_ulong)]


class _BssList(ctypes.Structure):
    _fields_ = [('total_size', wintypes.DWORD), ('count', wintypes.DWORD),
                ('items', _BssEntry * 1)]


def _mac(raw) -> str:
    return ':'.join(f'{b:02x}' for b in raw)


class _Session:
    """Open WLAN handle plus the list of Wi-Fi interfaces."""

    def __enter__(self):
        self.api = ctypes.WinDLL('wlanapi')
        self.api.WlanFreeMemory.argtypes = [ctypes.c_void_p]
        self.api.WlanFreeMemory.restype = None
        self.handle = wintypes.HANDLE()
        version = wintypes.DWORD()
        self.check(self.api.WlanOpenHandle(
            2, None, ctypes.byref(version), ctypes.byref(self.handle)))
        return self

    def __exit__(self, *exc):
        self.api.WlanCloseHandle(self.handle, None)

    @staticmethod
    def check(code: int) -> None:
        if code == ERROR_ACCESS_DENIED:
            raise WlanAccessDenied('Wi-Fi details need the Windows location permission')
        if code:
            raise OSError(code, ctypes.FormatError(code))

    def interfaces(self) -> List[_InterfaceInfo]:
        pointer = ctypes.POINTER(_InterfaceList)()
        self.check(self.api.WlanEnumInterfaces(self.handle, None, ctypes.byref(pointer)))
        try:
            first = ctypes.addressof(pointer.contents.items)
            items = (_InterfaceInfo * pointer.contents.count).from_address(first)
            return [_InterfaceInfo.from_buffer_copy(item) for item in items]
        finally:
            self.api.WlanFreeMemory(pointer)

    def query(self, guid: _Guid, opcode: int, kind):
        size = wintypes.DWORD()
        pointer = ctypes.c_void_p()
        self.check(self.api.WlanQueryInterface(
            self.handle, ctypes.byref(guid), opcode, None,
            ctypes.byref(size), ctypes.byref(pointer), None))
        try:
            return kind.from_buffer_copy(ctypes.string_at(pointer, ctypes.sizeof(kind)))
        finally:
            self.api.WlanFreeMemory(pointer)

    def try_number(self, guid: _Guid, opcode: int, kind) -> Optional[int]:
        try:
            return self.query(guid, opcode, kind).value
        except OSError as e:
            logger.debug("WLAN opcode %s unavailable: %s", opcode, e)
            return None

    def bss_list(self, guid: _Guid) -> List[WifiNetwork]:
        pointer = ctypes.POINTER(_BssList)()
        self.check(self.api.WlanGetNetworkBssList(
            self.handle, ctypes.byref(guid), None, _ANY_BSS_TYPE, False, None,
            ctypes.byref(pointer)))
        try:
            first = ctypes.addressof(pointer.contents.items)
            networks = []
            for entry in (_BssEntry * pointer.contents.count).from_address(first):
                band, channel = channel_from_frequency(entry.frequency_khz // 1000)
                networks.append(WifiNetwork(
                    ssid=entry.ssid.text(), bssid=_mac(entry.bssid), rssi=entry.rssi,
                    quality=entry.quality, channel=channel, band=band))
            return networks
        finally:
            self.api.WlanFreeMemory(pointer)


def current_connection() -> Optional[WifiConnection]:
    """The active Wi-Fi link, or None when not connected over Wi-Fi."""
    if not IS_WINDOWS:
        return None
    try:
        with _Session() as session:
            for item in session.interfaces():
                if item.state != _STATE_CONNECTED:
                    continue
                link = session.query(item.guid, _OPCODE_CURRENT_CONNECTION, _Connection).association
                bssid = _mac(link.bssid)
                channel = session.try_number(item.guid, _OPCODE_CHANNEL, ctypes.c_ulong)
                band = next((n.band for n in session.bss_list(item.guid) if n.bssid == bssid), None)
                if band is None and channel:
                    band = '2.4GHz' if channel <= 14 else '5GHz'
                return WifiConnection(
                    interface=item.description, ssid=link.ssid.text(), bssid=bssid,
                    rssi=session.try_number(item.guid, _OPCODE_RSSI, ctypes.c_long),
                    quality=link.quality, channel=channel, band=band,
                    phy=_PHY_NAMES.get(link.phy_type, f'802.11 ({link.phy_type})'),
                    rx_mbps=link.rx_rate / 1000, tx_mbps=link.tx_rate / 1000)
    except WlanAccessDenied:
        raise
    except OSError as e:
        logger.debug("No WLAN information: %s", e)
    return None


def scan_networks(rescan: bool = True) -> List[WifiNetwork]:
    """All access points in range; rescan asks the radio for a fresh list."""
    if not IS_WINDOWS:
        return []
    try:
        with _Session() as session:
            interfaces = session.interfaces()
            if rescan and interfaces:
                for item in interfaces:
                    session.api.WlanScan(session.handle, ctypes.byref(item.guid), None, None, None)
                time.sleep(_SCAN_WAIT_SECONDS)
            found = {}
            for item in interfaces:
                for network in session.bss_list(item.guid):
                    found[network.bssid] = network
            return sorted(found.values(), key=lambda n: -n.rssi)
    except WlanAccessDenied:
        raise
    except OSError as e:
        logger.debug("Wi-Fi scan failed: %s", e)
        return []

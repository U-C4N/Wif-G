"""Real ICMP echo without administrator rights.

Windows exposes IcmpSendEcho to normal users, which avoids both raw sockets
and parsing the localized output of ping.exe. Elsewhere the ping tool is used.
"""
import ctypes
import logging
import re
import socket
import statistics
import struct
import subprocess
import time
from dataclasses import dataclass
from typing import List, Optional

from .system import IS_WINDOWS

logger = logging.getLogger(__name__)

IP_SUCCESS = 0
IP_PACKET_TOO_BIG = 11009
IP_REQ_TIMED_OUT = 11010
IP_TTL_EXPIRED = 11013
_IP_FLAG_DF = 0x2


@dataclass
class PingReply:
    ok: bool
    status: int
    rtt_ms: Optional[float]
    address: Optional[str] = None


@dataclass
class PingStats:
    target: str
    sent: int
    rtts: List[float]

    @property
    def received(self) -> int:
        return len(self.rtts)

    @property
    def loss_pct(self) -> float:
        return round((self.sent - self.received) / self.sent * 100, 1) if self.sent else 0.0

    @property
    def avg_ms(self) -> Optional[float]:
        return round(statistics.mean(self.rtts), 1) if self.rtts else None

    @property
    def jitter_ms(self) -> Optional[float]:
        if len(self.rtts) < 2:
            return None
        gaps = [abs(b - a) for a, b in zip(self.rtts, self.rtts[1:])]
        return round(statistics.mean(gaps), 1)


class _IpOptions(ctypes.Structure):
    _fields_ = [
        ('ttl', ctypes.c_ubyte),
        ('tos', ctypes.c_ubyte),
        ('flags', ctypes.c_ubyte),
        ('options_size', ctypes.c_ubyte),
        ('options_data', ctypes.c_void_p),
    ]


class _EchoReply(ctypes.Structure):
    _fields_ = [
        ('address', ctypes.c_uint32),
        ('status', ctypes.c_uint32),
        ('round_trip_time', ctypes.c_uint32),
        ('data_size', ctypes.c_ushort),
        ('reserved', ctypes.c_ushort),
        ('data', ctypes.c_void_p),
        ('options', _IpOptions),
    ]


def _load_iphlpapi():
    api = ctypes.WinDLL('iphlpapi', use_last_error=True)
    api.IcmpCreateFile.restype = ctypes.c_void_p
    api.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
    api.IcmpSendEcho.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_ushort,
        ctypes.POINTER(_IpOptions), ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
    ]
    api.IcmpSendEcho.restype = ctypes.c_uint32
    return api


_iphlpapi = _load_iphlpapi() if IS_WINDOWS else None


def _ping_windows(address: str, timeout_ms: int, size: int, dont_fragment: bool, ttl: int) -> PingReply:
    destination = struct.unpack('=I', socket.inet_aton(address))[0]
    options = _IpOptions(ttl=ttl, flags=_IP_FLAG_DF if dont_fragment else 0)
    buffer = ctypes.create_string_buffer(ctypes.sizeof(_EchoReply) + size + 8)
    handle = _iphlpapi.IcmpCreateFile()
    try:
        start = time.perf_counter()
        count = _iphlpapi.IcmpSendEcho(
            handle, destination, b'w' * size, size, ctypes.byref(options),
            buffer, len(buffer), timeout_ms)
        elapsed = (time.perf_counter() - start) * 1000
        if count == 0:
            return PingReply(False, ctypes.get_last_error() or IP_REQ_TIMED_OUT, None)
        reply = ctypes.cast(buffer, ctypes.POINTER(_EchoReply)).contents
        ok = reply.status == IP_SUCCESS
        expired = reply.status == IP_TTL_EXPIRED
        source = socket.inet_ntoa(struct.pack('=I', reply.address)) if ok or expired else None
        return PingReply(ok, reply.status, round(elapsed, 2) if source else None, source)
    finally:
        _iphlpapi.IcmpCloseHandle(handle)


def _ping_command(address: str, timeout_ms: int, size: int, dont_fragment: bool, ttl: int) -> PingReply:
    cmd = ['ping', '-c', '1', '-W', str(max(1, round(timeout_ms / 1000))), '-s', str(size),
           '-t', str(ttl)]
    if dont_fragment:
        cmd += ['-M', 'do']
    try:
        proc = subprocess.run([*cmd, address], capture_output=True, text=True,
                              timeout=timeout_ms / 1000 + 2)
    except (OSError, subprocess.SubprocessError) as e:
        logger.debug("ping failed: %s", e)
        return PingReply(False, IP_REQ_TIMED_OUT, None)
    match = re.search(r'time[=<]([\d.]+)', proc.stdout)
    if proc.returncode == 0 and match:
        return PingReply(True, IP_SUCCESS, float(match.group(1)), address)
    hop = re.search(r'From (\d+\.\d+\.\d+\.\d+).*exceeded', proc.stdout)
    if hop:
        return PingReply(False, IP_TTL_EXPIRED, None, hop.group(1))
    too_big = 'too long' in (proc.stdout + proc.stderr).lower()
    return PingReply(False, IP_PACKET_TOO_BIG if too_big else IP_REQ_TIMED_OUT, None)


def ping(address: str, timeout_ms: int = 1000, size: int = 32,
         dont_fragment: bool = False, ttl: int = 128) -> PingReply:
    """Send one echo request to an IPv4 address."""
    send = _ping_windows if IS_WINDOWS else _ping_command
    return send(address, timeout_ms, size, dont_fragment, ttl)


def ping_series(address: str, count: int = 10, interval: float = 0.1,
                timeout_ms: int = 1000) -> PingStats:
    rtts = []
    for i in range(count):
        reply = ping(address, timeout_ms)
        if reply.ok:
            rtts.append(reply.rtt_ms)
        if i < count - 1:
            time.sleep(interval)
    return PingStats(address, count, rtts)


def discover_path_mtu(address: str, low: int = 1280, high: int = 1500) -> Optional[int]:
    """Largest unfragmented packet that reaches address, or None if unknown."""
    def fits(mtu: int) -> bool:
        # Two tries, so one lost packet does not look like a small MTU.
        return any(ping(address, 1000, mtu - 28, True).ok for _ in range(2))

    if fits(high):
        return high
    if not fits(low):
        return None
    while high - low > 1:
        middle = (low + high) // 2
        if fits(middle):
            low = middle
        else:
            high = middle
    return low

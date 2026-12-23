"""Internet speed test over several parallel HTTPS connections.

Only data that certainly crossed the line counts. A download counts when it arrives.
An upload counts once the server has confirmed it: a program can hand data to Windows
far faster than the line sends it, so counting at that point measures the buffers.
ndt7 (M-Lab) relies on the receiving side in the same way. The slow start is left out
as LibreSpeed does, and upload requests grow with the line as Cloudflare's test does.

Public test servers give every address a data quota: after a few runs Cloudflare
answers 429 for up to an hour. The test then moves on to the nearest spare server.
"""
import http.client
import logging
import os
import socket
import ssl
import statistics
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Dict, Iterator, List, Optional, Tuple

from . import icmp

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Server:
    name: str
    host: str
    download_path: str
    upload_path: str
    max_upload: int = 4_000_000


def _clouvider(city: str, code: str) -> Server:
    return Server(f'Clouvider {city}', f'{code}.speedtest.clouvider.net',
                  '/backend/garbage.php?ckSize=25', '/backend/empty.php',
                  max_upload=1_000_000)  # Larger requests are answered with 413.


# Cloudflare has a location near almost everyone. The spares are public LibreSpeed servers.
PRIMARY = Server('Cloudflare', 'speed.cloudflare.com', '/__down?bytes=25000000', '/__up')
SPARES = (
    _clouvider('Frankfurt', 'fra'), _clouvider('Amsterdam', 'ams'), _clouvider('London', 'lon'),
    _clouvider('New York', 'nyc'), _clouvider('Atlanta', 'atl'), _clouvider('Los Angeles', 'la'),
)
MAX_SPARES = 3

LATENCY_TARGET = '1.1.1.1'
DEFAULT_SECONDS = 10.0
CONNECTIONS = {'download': 6, 'upload': 3}
# Connections speed up gradually, so the first moments would drag the result down.
WARM_UP_SHARE = 0.3
WARM_UP_MAX_SECONDS = 3.0
MIN_MEASURED_SECONDS = 1.0
# Upload requests are sized to take about this long, so confirmations keep coming.
UPLOAD_REQUEST_SECONDS = 0.5
UPLOAD_FIRST, UPLOAD_MIN = 64_000, 16_000
# How long to wait for the server to confirm what is still under way at the end.
CONFIRM_SECONDS = 3.0
# Fast lines give a steady result early; there is no need to use up more data.
ENOUGH_BYTES = 250_000_000
DEFAULT_RETRY_SECONDS = 600
_HEADERS = {'User-Agent': 'wif-g-speedtest'}

ProgressCallback = Callable[[str, float, float], None]

# (host, kind) -> time.monotonic() until which the server asked to be left alone.
_blocked_until: Dict[Tuple[str, str], float] = {}


@dataclass
class SpeedResult:
    download_mbps: Optional[float]
    upload_mbps: Optional[float]
    idle_ms: Optional[float]
    loaded_ms: Optional[float]
    bytes_used: int
    seconds: float
    server: str = ''

    @property
    def bufferbloat_ms(self) -> Optional[float]:
        """How much latency rises while the line is busy."""
        if self.idle_ms is None or self.loaded_ms is None:
            return None
        return round(max(0.0, self.loaded_ms - self.idle_ms), 1)


class _Refused(Exception):
    """The server answered, but does not want to run the test."""

    def __init__(self, response: http.client.HTTPResponse):
        super().__init__(f'HTTP {response.status}')
        retry = response.getheader('Retry-After') or ''
        self.retry_seconds = int(retry) if retry.isdigit() else DEFAULT_RETRY_SECONDS


class _Ledger:
    """Bytes that crossed the line, booked on the time they took. Times count from the start."""
    SLICE = 0.1

    def __init__(self):
        self._start = time.perf_counter()
        self._lock = threading.Lock()
        self._slices: Dict[int, float] = {}
        self._pending: Dict[int, float] = {}
        self.used = 0

    def now(self) -> float:
        return time.perf_counter() - self._start

    def spend(self, size: int) -> None:
        """Count data against the user's allowance, whether or not it tells the speed."""
        with self._lock:
            self.used += size

    def add(self, begin: float, end: float, size: int) -> None:
        """Book bytes evenly over the slices from begin to end."""
        first, last = int(begin / self.SLICE), int(end / self.SLICE)
        with self._lock:
            for i in range(first, last + 1):
                overlap = min(end, (i + 1) * self.SLICE) - max(begin, i * self.SLICE)
                share = overlap / (end - begin) if last > first else 1.0
                self._slices[i] = self._slices.get(i, 0.0) + size * share

    @contextmanager
    def pending(self) -> Iterator[float]:
        """Marks data under way: from its start on, the picture is not complete yet."""
        begin = self.now()
        self._pending[threading.get_ident()] = begin
        try:
            yield begin
        finally:
            del self._pending[threading.get_ident()]

    def known_until(self) -> float:
        return min([self.now(), *self._pending.copy().values()])

    def mbps(self, begin: float, end: float) -> float:
        first, last = round(begin / self.SLICE), round(end / self.SLICE)
        if last <= first:
            return 0.0
        with self._lock:
            size = sum(self._slices.get(i, 0.0) for i in range(first, last))
        return size * 8 / ((last - first) * self.SLICE) / 1e6


def _connect(server: Server) -> http.client.HTTPConnection:
    return http.client.HTTPSConnection(server.host, timeout=5, context=ssl.create_default_context())


def _download(connection, server: Server, ledger: _Ledger, active: Callable[[], bool]) -> None:
    while active():
        connection.request('GET', server.download_path, headers=_HEADERS)
        response = connection.getresponse()
        if response.status != 200:
            raise _Refused(response)
        while active():
            chunk = response.read1(65536)
            if not chunk:
                break
            now = ledger.now()
            ledger.add(now, now, len(chunk))
            ledger.spend(len(chunk))


def _upload(connection, server: Server, ledger: _Ledger, active: Callable[[], bool]) -> None:
    # Random data, so that nothing on the way can compress it.
    data = memoryview(os.urandom(server.max_upload))
    size = min(UPLOAD_FIRST, server.max_upload)
    while active():
        with ledger.pending() as begin:
            connection.request('POST', server.upload_path, body=data[:size], headers={
                **_HEADERS, 'Content-Type': 'application/octet-stream'})
            response = connection.getresponse()
            response.read()
            end = ledger.now()
            ledger.spend(size)
            if response.status != 200:
                raise _Refused(response)
            ledger.add(begin, end, size)
        wanted = size * UPLOAD_REQUEST_SECONDS / max(end - begin, 0.001)
        size = int(min(max(wanted, UPLOAD_MIN), size * 4, server.max_upload))


_WORK = {'download': _download, 'upload': _upload}


def _keep_busy(kind: str, server: Server, ledger: _Ledger, active: Callable[[], bool],
               on_refused: Callable[[_Refused], None]) -> None:
    """One connection's work; reconnects when the connection breaks."""
    failures = 0
    while active() and failures < 3:
        connection = _connect(server)
        try:
            _WORK[kind](connection, server, ledger, active)
        except _Refused as e:
            on_refused(e)
        except (OSError, http.client.HTTPException) as e:
            failures += 1
            if active():
                logger.debug("%s connection to %s failed: %s", kind, server.name, e)
        finally:
            connection.close()


def _transfer(kind: str, server: Server, seconds: float, on_progress: Optional[ProgressCallback],
              on_busy: Callable[[], None]) -> Tuple[Optional[float], int]:
    """Load one server from parallel connections. Returns (Mbps or None, bytes moved)."""
    ledger = _Ledger()
    stopped = threading.Event()
    refusals: List[_Refused] = []
    warm = min(WARM_UP_MAX_SECONDS, seconds * WARM_UP_SHARE)

    def active() -> bool:
        return not stopped.is_set() and ledger.now() < seconds

    def on_refused(refusal: _Refused) -> None:
        refusals.append(refusal)
        stopped.set()

    threads = [threading.Thread(target=_keep_busy, args=(kind, server, ledger, active, on_refused), daemon=True)
               for _ in range(CONNECTIONS[kind])]
    for thread in threads:
        thread.start()

    busy = False
    while active() and any(thread.is_alive() for thread in threads):
        now = ledger.now()
        if not busy and now >= warm:
            busy = True
            on_busy()
        if ledger.used >= ENOUGH_BYTES and now >= warm + 2 * MIN_MEASURED_SECONDS:
            break
        if on_progress:
            known = ledger.known_until()
            begin = warm if known > warm + 0.5 else 0.0
            on_progress(kind, ledger.mbps(begin, known), min(1.0, now / seconds))
        time.sleep(0.05)
    end = min(ledger.now(), seconds)
    stopped.set()
    give_up = time.perf_counter() + CONFIRM_SECONDS
    for thread in threads:
        thread.join(timeout=max(0.0, give_up - time.perf_counter()))
    if refusals:
        logger.info("%s refused the %s test: %s", server.name, kind, refusals[0])
        _blocked_until[server.host, kind] = time.monotonic() + refusals[0].retry_seconds
    rate = round(ledger.mbps(warm, end), 1)
    if end - warm < MIN_MEASURED_SECONDS or not rate:
        return None, ledger.used
    if on_progress:
        on_progress(kind, rate, 1.0)
    return rate, ledger.used


def _nearest(servers: List[Server]) -> List[Server]:
    """Reachable servers, the quickest to connect first."""
    def connect_time(server: Server) -> Optional[float]:
        start = time.perf_counter()
        try:
            socket.create_connection((server.host, 443), timeout=2).close()
        except OSError:
            return None
        return time.perf_counter() - start

    if not servers:
        return []
    with ThreadPoolExecutor(max_workers=len(servers)) as pool:
        times = list(pool.map(connect_time, servers))
    return [server for _, server in sorted(
        ((t, s) for t, s in zip(times, servers) if t is not None), key=lambda pair: pair[0])]


def _candidates(kind: str) -> Iterator[Server]:
    def allowed(server: Server) -> bool:
        return time.monotonic() >= _blocked_until.get((server.host, kind), 0)

    if allowed(PRIMARY):
        yield PRIMARY
    yield from _nearest([s for s in SPARES if allowed(s)])[:MAX_SPARES]


def _measure(kind: str, seconds: float, on_progress: Optional[ProgressCallback],
             on_busy: Callable[[], None] = lambda: None) -> Tuple[Optional[float], int, str]:
    """Try servers until one completes. Returns (Mbps or None, bytes moved, server name)."""
    moved = 0
    for server in _candidates(kind):
        rate, transferred = _transfer(kind, server, seconds, on_progress, on_busy)
        moved += transferred
        if rate is not None:
            return rate, moved, server.name
    logger.warning("No server could run the %s test", kind)
    return None, moved, ''


def _median_ping(count: int, interval: float) -> Optional[float]:
    rtts = icmp.ping_series(LATENCY_TARGET, count, interval).rtts
    return round(statistics.median(rtts), 1) if rtts else None


def run_speed_test(seconds: float = DEFAULT_SECONDS,
                   on_progress: Optional[ProgressCallback] = None) -> SpeedResult:
    """Measure download, upload and latency with an idle and a busy line."""
    start = time.perf_counter()
    if on_progress:
        on_progress('latency', 0.0, 0.0)
    idle = _median_ping(10, 0.1)

    loaded: List[Optional[float]] = []
    loaded_pings = int(max(1.0, seconds * (1 - WARM_UP_SHARE) - 0.5) / 0.2)
    probers: List[threading.Thread] = []

    def probe_busy_line():
        prober = threading.Thread(
            target=lambda: loaded.append(_median_ping(loaded_pings, 0.2)), daemon=True)
        probers.append(prober)
        prober.start()

    download, down_bytes, down_server = _measure('download', seconds, on_progress, probe_busy_line)
    for prober in probers:
        prober.join(timeout=5)
    upload, up_bytes, up_server = _measure('upload', seconds, on_progress)

    return SpeedResult(
        download, upload, idle, loaded[-1] if loaded and download is not None else None,
        down_bytes + up_bytes, round(time.perf_counter() - start, 1),
        ', '.join(name for name in dict.fromkeys((down_server, up_server)) if name))

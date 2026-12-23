"""Speed test against a real local HTTP server, one path of which refuses."""
import http.client
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src.network_analyzer import speedtest
from src.network_analyzer.app import NetworkAnalyzerEngine
from src.network_analyzer.config import load_config
from src.network_analyzer.speedtest import Server, SpeedResult

LIMITED = Server('Limited', 'limited', '/limited', '/up')
SPARE = Server('Spare', 'spare', '/data', '/up')
BROKEN = Server('Broken', 'broken', '/limited', '/limited')
TOO_LARGE = Server('TooLarge', 'toolarge', '/data', '/toolarge')
THROTTLED = Server('Throttled', 'throttled', '/throttled', '/throttled')
LINE_MBPS = 16


class Line:
    """A line of known speed that every connection shares."""

    def __init__(self):
        self._lock = threading.Lock()
        self._free_at = 0.0

    def carry(self, size):
        with self._lock:
            self._free_at = max(self._free_at, time.perf_counter()) + size * 8 / (LINE_MBPS * 1e6)
            wait = self._free_at - time.perf_counter()
        time.sleep(max(0.0, wait))


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    requests = []
    line = Line()

    def log_message(self, *args):
        pass

    def _refuse(self):
        self.send_response(429)
        self.send_header('Retry-After', '3514')
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_GET(self):
        self.requests.append(self.path)
        if self.path == '/limited':
            return self._refuse()
        self.send_response(200)
        self.send_header('Content-Length', '1000000')
        self.end_headers()
        try:
            for _ in range(100):
                if self.path == '/throttled':
                    self.line.carry(10000)
                self.wfile.write(bytes(10000))
        except OSError:
            pass  # The client stops reading at its deadline.

    def do_POST(self):
        self.requests.append(self.path)
        try:
            left = int(self.headers['Content-Length'])
            while left and (block := self.rfile.read(min(10000, left))):
                left -= len(block)
                if self.path in ('/throttled', '/toolarge'):
                    self.line.carry(len(block))
            if self.path == '/limited':
                return self._refuse()
            if self.path == '/toolarge':
                return self.send_error(413)
            self.send_response(200)
            self.send_header('Content-Length', '0')
            self.end_headers()
        except OSError:
            pass


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # Clients hang up in the middle of a transfer by design.


@pytest.fixture(autouse=True)
def local_server(monkeypatch):
    server = QuietServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    Handler.requests = []
    monkeypatch.setattr(speedtest, '_connect', lambda _: http.client.HTTPConnection(*server.server_address, timeout=5))
    monkeypatch.setattr(speedtest, '_nearest', lambda servers: list(servers))
    monkeypatch.setattr(speedtest, '_blocked_until', {})
    monkeypatch.setattr(speedtest, 'MIN_MEASURED_SECONDS', 0.2)
    yield
    server.shutdown()
    server.server_close()


def use(monkeypatch, primary, *spares):
    monkeypatch.setattr(speedtest, 'PRIMARY', primary)
    monkeypatch.setattr(speedtest, 'SPARES', spares)


def test_refused_download_moves_to_another_server(monkeypatch):
    """Cloudflare answers 429 for an hour once a home has used its quota."""
    use(monkeypatch, LIMITED, SPARE)
    result = speedtest.run_speed_test(0.6)
    assert result.download_mbps > 0
    assert result.upload_mbps > 0
    assert result.server == 'Spare, Limited'


def test_refused_server_is_left_alone_until_retry_after(monkeypatch):
    use(monkeypatch, LIMITED, SPARE)
    speedtest.run_speed_test(0.6)
    Handler.requests.clear()
    speedtest.run_speed_test(0.6)
    assert '/limited' not in Handler.requests


def test_gives_up_quickly_when_every_server_refuses(monkeypatch):
    use(monkeypatch, BROKEN, BROKEN)
    started = time.perf_counter()
    result = speedtest.run_speed_test(5.0)
    assert (result.download_mbps, result.upload_mbps, result.server) == (None, None, '')
    assert time.perf_counter() - started < 5


def test_known_line_speed_is_measured(monkeypatch):
    """Both directions over one line whose speed is known."""
    use(monkeypatch, THROTTLED)
    result = speedtest.run_speed_test(3.0)
    assert result.download_mbps == pytest.approx(LINE_MBPS, rel=0.15)
    assert result.upload_mbps == pytest.approx(LINE_MBPS, rel=0.15)


def test_rejected_upload_is_not_a_speed(monkeypatch):
    """A spare server took the data, answered 413, and the data still counted."""
    use(monkeypatch, TOO_LARGE)
    result = speedtest.run_speed_test(3.0)
    assert result.download_mbps > 0
    assert result.upload_mbps is None


def test_first_server_is_kept_when_it_works(monkeypatch):
    use(monkeypatch, SPARE, BROKEN)
    assert speedtest.run_speed_test(0.6).server == 'Spare'


def test_speed_from_the_menu_reaches_the_report(tmp_path):
    """The menu used to show the result and drop it."""
    engine = NetworkAnalyzerEngine(load_config())
    engine.record_speed(SpeedResult(93.4, 18.2, 6.0, 41.0, 120_000_000, 11.0, 'Cloudflare'))
    with open(engine.export_report('html', str(tmp_path)), encoding='utf-8') as f:
        html = f.read()
    assert '93.4' in html
    assert '18.2' in html
    assert 'Cloudflare' in html

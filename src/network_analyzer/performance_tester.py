import asyncio
import socket
import time
import logging
import statistics
from typing import List, Optional
from dataclasses import dataclass

from . import icmp, speedtest

logger = logging.getLogger(__name__)


@dataclass
class LatencyResult:
    target: str
    avg_latency: float
    min_latency: float
    max_latency: float
    samples: int


@dataclass
class JitterResult:
    target: str
    jitter: float
    samples: int


@dataclass
class PacketLossResult:
    target: str
    sent: int
    received: int
    loss_percentage: float


@dataclass
class BandwidthResult:
    download_speed_mbps: float
    test_duration: float
    bytes_received: int
    upload_speed_mbps: float = 0
    idle_latency_ms: Optional[float] = None
    loaded_latency_ms: Optional[float] = None
    server: str = ''

    @classmethod
    def from_speed(cls, result: speedtest.SpeedResult) -> 'BandwidthResult':
        return cls(
            download_speed_mbps=result.download_mbps or 0,
            test_duration=result.seconds,
            bytes_received=result.bytes_used,
            upload_speed_mbps=result.upload_mbps or 0,
            idle_latency_ms=result.idle_ms,
            loaded_latency_ms=result.loaded_ms,
            server=result.server,
        )


@dataclass
class TracerouteHop:
    hop_number: int
    ip: Optional[str]
    latency: Optional[float]
    hostname: Optional[str]


class PerformanceTests:
    DEFAULT_TARGETS = ['8.8.8.8', '1.1.1.1']

    def __init__(self, gateway: Optional[str] = None):
        self._gateway = gateway

    async def latency_test(
        self,
        targets: Optional[List[str]] = None,
        samples: int = 10,
        timeout: float = 2.0
    ) -> List[LatencyResult]:
        if targets is None:
            targets = self.DEFAULT_TARGETS.copy()
            if self._gateway:
                targets.insert(0, self._gateway)

        results = []
        for target in targets:
            latencies = await self._measure_latencies(target, samples, timeout)
            if latencies:
                results.append(LatencyResult(
                    target=target,
                    avg_latency=round(statistics.mean(latencies), 2),
                    min_latency=round(min(latencies), 2),
                    max_latency=round(max(latencies), 2),
                    samples=len(latencies)
                ))
            else:
                results.append(LatencyResult(
                    target=target,
                    avg_latency=-1,
                    min_latency=-1,
                    max_latency=-1,
                    samples=0
                ))
        return results

    async def _measure_latencies(
        self,
        target: str,
        samples: int,
        timeout: float
    ) -> List[float]:
        """Round trips in ms: real ping, or TCP handshakes where ping is blocked."""
        rtts = await asyncio.to_thread(self._icmp_rtts, target, samples, 0.1, timeout)
        if rtts:
            return rtts

        latencies = []
        for _ in range(samples):
            latency = await self._tcp_ping(target, timeout)
            if latency is None and not latencies:
                break  # Nothing answers; do not wait out every sample.
            if latency is not None:
                latencies.append(latency)
            await asyncio.sleep(0.1)
        return latencies

    @staticmethod
    def _icmp_rtts(target: str, count: int, interval: float, timeout: float) -> List[float]:
        try:
            address = socket.gethostbyname(target)
        except OSError:
            return []
        return icmp.ping_series(address, count, interval, int(timeout * 1000)).rtts

    async def _tcp_ping(self, target: str, timeout: float) -> Optional[float]:
        # 443 first: public DNS servers silently drop port 80, which cost a full timeout.
        for port in (443, 80):
            start = time.perf_counter()
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(target, port), timeout=timeout)
            except (OSError, asyncio.TimeoutError):
                continue
            elapsed = (time.perf_counter() - start) * 1000
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass  # The handshake was measured; how it closes is irrelevant.
            return elapsed
        return None

    async def jitter_test(
        self,
        target: str = '8.8.8.8',
        samples: int = 20,
        timeout: float = 2.0
    ) -> JitterResult:
        latencies = await self._measure_latencies(target, samples, timeout)

        if len(latencies) < 2:
            return JitterResult(target=target, jitter=-1, samples=0)

        differences = []
        for i in range(1, len(latencies)):
            diff = abs(latencies[i] - latencies[i-1])
            differences.append(diff)

        jitter = statistics.mean(differences) if differences else 0

        return JitterResult(
            target=target,
            jitter=round(jitter, 2),
            samples=len(latencies)
        )

    async def packet_loss_test(
        self,
        target: str = '8.8.8.8',
        probes: int = 50,
        timeout: float = 1.0
    ) -> PacketLossResult:
        successful = len(await asyncio.to_thread(self._icmp_rtts, target, probes, 0.05, timeout))
        if not successful:
            results = await asyncio.gather(*(self._tcp_probe(target, timeout) for _ in range(probes)))
            successful = sum(1 for r in results if r)

        loss_pct = ((probes - successful) / probes) * 100

        return PacketLossResult(
            target=target,
            sent=probes,
            received=successful,
            loss_percentage=round(loss_pct, 2)
        )

    async def _tcp_probe(self, target: str, timeout: float) -> bool:
        for port in (443, 80):
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(target, port),
                    timeout=timeout
                )
                writer.close()
                await writer.wait_closed()
                return True
            except (socket.error, asyncio.TimeoutError, OSError, ConnectionRefusedError):
                continue
        return False

    async def bandwidth_estimate(self, test_duration: float = speedtest.DEFAULT_SECONDS) -> BandwidthResult:
        """Download and upload speed. Zero means the test server was unreachable."""
        return BandwidthResult.from_speed(
            await asyncio.to_thread(speedtest.run_speed_test, test_duration))

    async def traceroute_lite(
        self,
        target: str = '8.8.8.8',
        max_hops: int = 15,
        timeout: float = 2.0
    ) -> List[TracerouteHop]:
        try:
            address = await asyncio.to_thread(socket.gethostbyname, target)
        except OSError:
            return []

        hops = []
        for ttl in range(1, max_hops + 1):
            reply = await asyncio.to_thread(icmp.ping, address, int(timeout * 1000), 32, False, ttl)
            hops.append(TracerouteHop(ttl, reply.address, reply.rtt_ms, None))
            if reply.ok:
                break
        return hops

    def run_latency_test(
        self,
        targets: Optional[List[str]] = None,
        samples: int = 10
    ) -> List[LatencyResult]:
        return asyncio.run(self.latency_test(targets, samples))

    def run_jitter_test(
        self,
        target: str = '8.8.8.8',
        samples: int = 20
    ) -> JitterResult:
        return asyncio.run(self.jitter_test(target, samples))

    def run_packet_loss_test(
        self,
        target: str = '8.8.8.8',
        probes: int = 50
    ) -> PacketLossResult:
        return asyncio.run(self.packet_loss_test(target, probes))

    def run_bandwidth_estimate(
        self,
        test_duration: float = speedtest.DEFAULT_SECONDS
    ) -> BandwidthResult:
        return asyncio.run(self.bandwidth_estimate(test_duration))

    def run_traceroute_lite(
        self,
        target: str = '8.8.8.8',
        max_hops: int = 15
    ) -> List[TracerouteHop]:
        return asyncio.run(self.traceroute_lite(target, max_hops))

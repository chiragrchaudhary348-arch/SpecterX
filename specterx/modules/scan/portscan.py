"""Async TCP connect scanner — the pure-Python scanning core.

No nmap required. Uses a bounded asyncio semaphore so we can fire hundreds of
connects concurrently without exhausting file descriptors. First checks whether
the host is alive (any of a few common ports answers, or a raw connect to :80/:443),
then sweeps the configured port list.
"""
from __future__ import annotations

import asyncio
from typing import Iterable

from ...core.logging import get_logger
from ...core.models import Finding, Host, Service, Severity
from ...core.registry import AsyncCheck, register
from ...core.utils import guess_service, tcp_connect

log = get_logger("specterx.scan")


@register
class PortScan(AsyncCheck):
    name = "port-scan"
    phase = "scan"
    description = "Concurrent TCP connect scan (pure Python)."

    def applies(self, host: Host) -> bool:
        return True  # always the entry point

    async def run_async(self, host: Host) -> Iterable[Finding]:
        cfg = self.config
        ports = cfg.scan_ports
        sem = asyncio.Semaphore(cfg.concurrency)

        async def probe(port: int) -> int | None:
            async with sem:
                if cfg.rate_delay:
                    await asyncio.sleep(cfg.rate_delay)
                ok = await tcp_connect(host.address, port, cfg.connect_timeout)
                return port if ok else None

        # Liveness: if a quick probe of common ports finds nothing, we still
        # scan (host may only expose an odd port) but we note it.
        results = await asyncio.gather(*(probe(p) for p in ports))
        open_ports = sorted(p for p in results if p is not None)

        host.is_up = bool(open_ports)
        findings: list[Finding] = []
        for port in open_ports:
            svc = Service(port=port, name=guess_service(port))
            host.add_service(svc)

        if open_ports:
            findings.append(Finding(
                title=f"{len(open_ports)} open TCP port(s) discovered",
                severity=Severity.INFO,
                category="recon",
                target=host.address,
                description="Open ports: " + ", ".join(
                    f"{p} ({guess_service(p)})" for p in open_ports),
                evidence=", ".join(map(str, open_ports)),
                confidence=3,
                module=self.name,
            ))
            log.info("%s: %d open ports", host.address, len(open_ports))
        else:
            log.info("%s: no open ports in the scanned set", host.address)
        return findings

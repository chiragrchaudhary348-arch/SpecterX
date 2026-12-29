"""Service fingerprinting.

For every open port we grab a banner (sending a protocol-appropriate probe when
the service is silent until spoken to) and parse out product + version. That
version string is what the CVE matcher and known-vuln signatures feed on, so this
module is the hinge between 'a port is open' and 'this port is vulnerable'.
"""
from __future__ import annotations

import asyncio
import re
from typing import Iterable

from ...core.logging import get_logger
from ...core.models import Finding, Host, Service, Severity
from ...core.registry import AsyncCheck, register
from ...core.utils import grab_banner

log = get_logger("specterx.fingerprint")

# Probe bytes for services that won't talk first.
_PROBES: dict[int, bytes] = {
    80: b"GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: SpecterX\r\n\r\n",
    8080: b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n",
    8180: b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n",
    8000: b"GET / HTTP/1.0\r\nHost: %s\r\n\r\n",
    443: b"",
    6379: b"INFO\r\n",
    11211: b"version\r\n",
    9200: b"GET / HTTP/1.0\r\n\r\n",
}

# (regex, product, name) applied against the banner text to extract a version.
_FINGERPRINTS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"vsftpd\s+([\d.]+)", re.I), "vsftpd", "ftp"),
    (re.compile(r"ProFTPD\s+([\d.]+)", re.I), "ProFTPD", "ftp"),
    (re.compile(r"Pure-FTPd", re.I), "Pure-FTPd", "ftp"),
    (re.compile(r"OpenSSH[_ ]([\w.\-p]+)", re.I), "OpenSSH", "ssh"),
    (re.compile(r"Dropbear[_ ]?([\d.]+)?", re.I), "Dropbear", "ssh"),
    (re.compile(r"Apache/?([\d.]+)?", re.I), "Apache httpd", "http"),
    (re.compile(r"nginx/?([\d.]+)?", re.I), "nginx", "http"),
    (re.compile(r"Microsoft-IIS/([\d.]+)", re.I), "Microsoft IIS", "http"),
    (re.compile(r"lighttpd/([\d.]+)", re.I), "lighttpd", "http"),
    (re.compile(r"Jetty\(?([\d.]+)?", re.I), "Jetty", "http"),
    (re.compile(r"Postfix", re.I), "Postfix", "smtp"),
    (re.compile(r"Sendmail\s+([\d.]+)", re.I), "Sendmail", "smtp"),
    (re.compile(r"Exim\s+([\d.]+)", re.I), "Exim", "smtp"),
    (re.compile(r"mysql.*?([\d.]+[\w\-]*)", re.I), "MySQL", "mysql"),
    (re.compile(r"([\d.]+)-\d+ubuntu", re.I), "MySQL", "mysql"),
    (re.compile(r"PostgreSQL", re.I), "PostgreSQL", "postgresql"),
    (re.compile(r"Redis.*?redis_version:([\d.]+)", re.I | re.S), "Redis", "redis"),
    (re.compile(r"VERSION\s+([\d.]+)", re.I), "memcached", "memcached"),
    (re.compile(r"UnrealIRCd", re.I), "UnrealIRCd", "irc"),
    (re.compile(r"Unreal3\.2\.8\.1", re.I), "UnrealIRCd", "irc"),
    (re.compile(r"(?:Samba|smbd)\s*([\d.]+)?", re.I), "Samba", "smb"),
    (re.compile(r"ISC BIND\s+([\w.\-]+)", re.I), "ISC BIND", "domain"),
    (re.compile(r"Telnet", re.I), "telnetd", "telnet"),
]


@register
class BannerGrab(AsyncCheck):
    name = "service-fingerprint"
    phase = "fingerprint"
    description = "Grab banners and extract product/version for each open port."

    def applies(self, host: Host) -> bool:
        return bool(host.open_ports)

    async def run_async(self, host: Host) -> Iterable[Finding]:
        findings: list[Finding] = []
        sem = asyncio.Semaphore(min(self.config.concurrency, 100))

        async def fp(svc: Service):
            async with sem:
                probe = _PROBES.get(svc.port)
                if probe:
                    probe = probe.replace(b"%s", host.address.encode())
                banner = await grab_banner(
                    host.address, svc.port, self.config.read_timeout, probe)
                if not banner:
                    return
                svc.banner = banner[:500]
                self._parse(svc)

        await asyncio.gather(*(fp(s) for s in host.services.values()))

        # Emit one INFO finding summarising what we fingerprinted.
        identified = [s for s in host.services.values() if s.product]
        for s in identified:
            ver = f" {s.version}" if s.version else ""
            findings.append(Finding(
                title=f"Service identified: {s.product}{ver} on port {s.port}",
                severity=Severity.INFO,
                category="recon",
                target=host.address,
                port=s.port,
                service=s.name,
                description=f"Banner-based identification of {s.product}{ver}.",
                evidence=s.banner[:300],
                confidence=2,
                module=self.name,
            ))
        if identified:
            log.info("%s: fingerprinted %d/%d services",
                     host.address, len(identified), len(host.services))
        return findings

    def _parse(self, svc: Service) -> None:
        text = svc.banner
        for rx, product, name in _FINGERPRINTS:
            m = rx.search(text)
            if m:
                svc.product = product
                svc.name = name or svc.name
                if m.groups() and m.group(1):
                    svc.version = m.group(1)
                svc.cpe = self._cpe(product, svc.version)
                return

    @staticmethod
    def _cpe(product: str, version: str) -> str:
        slug = {
            "vsftpd": "vsftpd:vsftpd", "OpenSSH": "openbsd:openssh",
            "Apache httpd": "apache:http_server", "nginx": "nginx:nginx",
            "MySQL": "mysql:mysql", "PostgreSQL": "postgresql:postgresql",
            "Samba": "samba:samba", "UnrealIRCd": "unrealircd:unrealircd",
            "ProFTPD": "proftpd:proftpd", "ISC BIND": "isc:bind",
        }.get(product, "")
        if not slug:
            return ""
        return f"cpe:/a:{slug}:{version}" if version else f"cpe:/a:{slug}"

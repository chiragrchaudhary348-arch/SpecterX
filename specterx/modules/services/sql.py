"""Database exposure checks (MySQL, PostgreSQL, Redis, MongoDB, memcached).

The common real-world finding is a database bound to a public interface. For MySQL
we read the greeting packet (version + whether the host is allowed to connect).
For Redis/memcached we test for *unauthenticated* access, which is a frequent and
serious misconfiguration. All checks are read-only.
"""
from __future__ import annotations

import socket
from typing import Iterable

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register
from ...core.utils import send_recv


@register
class DatabaseEnum(Check):
    name = "db-enum"
    phase = "enum"
    requires_ports = (3306, 5432, 6379, 11211, 27017, 1433)
    description = "Detect exposed / unauthenticated databases and caches."

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        if host.has_port(3306):
            out.extend(self._mysql(host))
        if host.has_port(5432):
            out.append(self._exposed("PostgreSQL", host, 5432,
                                     "postgresql"))
        if host.has_port(1433):
            out.append(self._exposed("Microsoft SQL Server", host, 1433, "ms-sql"))
        if host.has_port(27017):
            out.append(self._exposed("MongoDB", host, 27017, "mongodb"))
        if host.has_port(6379):
            out.extend(self._redis(host))
        if host.has_port(11211):
            out.extend(self._memcached(host))
        return [f for f in out if f]

    def _exposed(self, product, host, port, name) -> Finding:
        return Finding(
            title=f"{product} exposed on the network",
            severity=Severity.MEDIUM, category="exposure", target=host.address,
            port=port, service=name,
            description=f"{product} is reachable. Databases should not be exposed "
                        f"beyond the application tier.",
            remediation="Bind to localhost / restrict with a firewall; require auth.",
            confidence=Confidence.CONFIRMED, module=self.name,
        )

    def _mysql(self, host) -> list[Finding]:
        out = [self._exposed("MySQL", host, 3306, "mysql")]
        try:
            with socket.create_connection((host.address, 3306),
                                          timeout=self.config.read_timeout) as s:
                s.settimeout(self.config.read_timeout)
                data = s.recv(1024)
            if len(data) > 5 and data[4] == 10:  # protocol v10 greeting
                # version string is null-terminated starting at byte 5
                end = data.index(b"\x00", 5)
                version = data[5:end].decode("latin-1", "replace")
                svc = host.service_on(3306)
                if svc:
                    svc.product, svc.version = "MySQL", version
                out.append(Finding(
                    title=f"MySQL version disclosed: {version}",
                    severity=Severity.INFO, category="recon", target=host.address,
                    port=3306, service="mysql", evidence=version,
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))
            elif b"not allowed to connect" in data:
                out.append(Finding(
                    title="MySQL reachable (host-based ACL active)",
                    severity=Severity.LOW, category="exposure", target=host.address,
                    port=3306, service="mysql",
                    evidence=data.decode("latin-1", "replace")[:120],
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))
        except (OSError, ValueError):
            pass
        return out

    def _redis(self, host) -> list[Finding]:
        reply = send_recv(host.address, 6379, b"INFO\r\n",
                          self.config.read_timeout)
        if b"redis_version" in reply:
            return [Finding(
                title="Redis accessible WITHOUT authentication",
                severity=Severity.CRITICAL, category="exposure",
                target=host.address, port=6379, service="redis", cvss=9.8,
                description="Unauthenticated Redis lets anyone read/write all data "
                            "and often achieve RCE (e.g. writing an SSH key / module).",
                evidence=reply.decode("latin-1", "replace")[:160],
                remediation="Set 'requirepass', bind to localhost, enable protected-mode.",
                exploit_hints=["redis-cli -h <host>",
                               "msf: exploit/linux/redis/redis_unauth_exec"],
                confidence=Confidence.CONFIRMED, module=self.name,
            )]
        return [self._exposed("Redis", host, 6379, "redis")]

    def _memcached(self, host) -> list[Finding]:
        reply = send_recv(host.address, 11211, b"version\r\n",
                          self.config.read_timeout)
        if b"VERSION" in reply:
            return [Finding(
                title="memcached accessible without authentication",
                severity=Severity.HIGH, category="exposure", target=host.address,
                port=11211, service="memcached", cvss=7.5,
                description="Unauthenticated memcached exposes cached data and can be "
                            "abused for large DRDoS amplification.",
                evidence=reply.decode("latin-1", "replace").strip(),
                remediation="Bind to localhost, disable UDP, add SASL auth.",
                confidence=Confidence.CONFIRMED, module=self.name,
            )]
        return []

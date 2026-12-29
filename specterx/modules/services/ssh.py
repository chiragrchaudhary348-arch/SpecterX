"""SSH enumeration.

Generic, works against any SSH server: reports the version, flags end-of-life /
known-weak OpenSSH builds, and notes weak key-exchange / legacy protocol support
when the banner reveals it. Does NOT brute force (safe-by-default); it suggests
the relevant tooling in exploit_hints instead.
"""
from __future__ import annotations

import re
from typing import Iterable

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register
from ...core.utils import sync_banner

_OPENSSH_RX = re.compile(r"OpenSSH[_ ]([\d]+\.[\d]+)", re.I)


@register
class SshEnum(Check):
    name = "ssh-enum"
    phase = "enum"
    requires_ports = (22, 2222)
    description = "SSH version analysis and weak-config detection."

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        for port in (22, 2222):
            svc = host.service_on(port)
            if not svc:
                continue
            banner = svc.banner or sync_banner(host.address, port,
                                               self.config.read_timeout)
            if not banner:
                continue

            if "SSH-1" in banner and "SSH-1.99" not in banner:
                out.append(Finding(
                    title="SSH protocol version 1 supported",
                    severity=Severity.HIGH, category="misconfig",
                    target=host.address, port=port, service="ssh",
                    description="SSHv1 is cryptographically broken and allows MITM.",
                    evidence=banner, remediation="Disable SSHv1; allow only SSHv2.",
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))

            m = _OPENSSH_RX.search(banner)
            if m:
                ver = float(m.group(1))
                if ver < 7.0:
                    out.append(Finding(
                        title=f"Outdated OpenSSH {m.group(1)} (multiple CVEs)",
                        severity=Severity.MEDIUM, category="cve",
                        target=host.address, port=port, service="ssh",
                        description="This OpenSSH branch is end-of-life and affected "
                                    "by several disclosed vulnerabilities "
                                    "(e.g. user enumeration, auth issues).",
                        evidence=banner,
                        remediation="Upgrade OpenSSH to a current supported release.",
                        references=["https://www.openssh.com/security.html"],
                        exploit_hints=["msf: auxiliary/scanner/ssh/ssh_enumusers"],
                        confidence=Confidence.POSSIBLE, module=self.name,
                    ))
        return out

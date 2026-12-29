"""Telnet enumeration — presence of telnet is itself a finding."""
from __future__ import annotations

from typing import Iterable

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register
from ...core.utils import sync_banner


@register
class TelnetEnum(Check):
    name = "telnet-enum"
    phase = "enum"
    requires_ports = (23, 2323)
    description = "Flag cleartext Telnet and capture its login banner."

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        for port in (23, 2323):
            if not host.has_port(port):
                continue
            banner = sync_banner(host.address, port, self.config.read_timeout)
            out.append(Finding(
                title="Telnet service exposed (cleartext remote shell)",
                severity=Severity.HIGH, category="misconfig",
                target=host.address, port=port, service="telnet",
                description="Telnet transmits credentials and all session data in "
                            "cleartext and is trivially sniffed on the network.",
                evidence=banner[:200] or "(telnet port open)",
                remediation="Disable Telnet; use SSH instead.",
                exploit_hints=["telnet <host>",
                               "msf: auxiliary/scanner/telnet/telnet_login"],
                confidence=Confidence.CONFIRMED, module=self.name,
            ))
        return out

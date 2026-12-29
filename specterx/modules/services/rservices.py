"""Berkeley r-services (rexec/rlogin/rsh) and other legacy remote-access ports.

These (512/513/514) are inherently insecure trust-based remote execution services.
Their mere presence is a high-severity finding. Also covers the Metasploitable
1524 'bindshell' (an open root shell) which we verify by connecting and checking
for a shell prompt.
"""
from __future__ import annotations

import socket
from typing import Iterable

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register


@register
class RServicesEnum(Check):
    name = "rservices-enum"
    phase = "enum"
    requires_ports = (512, 513, 514, 1524)
    description = "Detect insecure r-services and open bind shells."

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        names = {512: "exec (rexec)", 513: "login (rlogin)", 514: "shell (rsh)"}
        for port, label in names.items():
            if host.has_port(port):
                out.append(Finding(
                    title=f"Insecure r-service exposed: {label}",
                    severity=Severity.HIGH, category="misconfig",
                    target=host.address, port=port, service="rservice",
                    description="Berkeley r-services use host-based trust and send "
                                "credentials in cleartext; trivially abused.",
                    remediation="Disable rexec/rlogin/rsh; use SSH.",
                    exploit_hints=["rlogin -l root <host>",
                                   "msf: auxiliary/scanner/rservices/rlogin_login"],
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))

        if host.has_port(1524):
            out.append(self._bindshell(host))
        return [f for f in out if f]

    def _bindshell(self, host) -> Finding:
        evidence = ""
        confirmed = False
        try:
            with socket.create_connection((host.address, 1524),
                                          timeout=self.config.read_timeout) as s:
                s.settimeout(self.config.read_timeout)
                s.sendall(b"id\n")
                data = s.recv(512).decode("latin-1", "replace")
                evidence = data.strip()
                if "uid=" in data or "root@" in data or "#" in data:
                    confirmed = True
        except OSError:
            pass
        return Finding(
            title="Open root bind shell on port 1524",
            severity=Severity.CRITICAL, category="backdoor", target=host.address,
            port=1524, service="bindshell", cvss=10.0,
            description="Port 1524 exposes an interactive shell with no "
                        "authentication — instant full system compromise.",
            evidence=evidence or "(port 1524 open; shell suspected)",
            remediation="This host is backdoored/compromised. Rebuild it.",
            exploit_hints=["nc <host> 1524"],
            confidence=Confidence.CONFIRMED if confirmed else Confidence.LIKELY,
            module=self.name,
        )

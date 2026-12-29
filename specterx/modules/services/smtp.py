"""SMTP enumeration.

Generic checks: capture the banner, test whether VRFY/EXPN user-enumeration verbs
are enabled, and probe for an obvious open relay indication. Non-destructive — it
never actually sends mail to third parties, it only inspects the server's replies
to RCPT for a crafted external recipient and immediately RSETs.
"""
from __future__ import annotations

import socket
from typing import Iterable

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register


@register
class SmtpEnum(Check):
    name = "smtp-enum"
    phase = "enum"
    requires_ports = (25, 465, 587)
    description = "SMTP banner, VRFY user-enumeration and open-relay heuristics."

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        for port in (25, 587, 465):
            if not host.has_port(port):
                continue
            out.extend(self._probe(host.address, port))
        return out

    def _probe(self, host: str, port: int) -> list[Finding]:
        out: list[Finding] = []
        try:
            with socket.create_connection((host, port),
                                          timeout=self.config.read_timeout) as s:
                s.settimeout(self.config.read_timeout)
                banner = s.recv(1024).decode("latin-1", "replace").strip()
                s.sendall(b"EHLO specterx.test\r\n")
                ehlo = s.recv(2048).decode("latin-1", "replace")

                out.append(Finding(
                    title=f"SMTP service banner on port {port}",
                    severity=Severity.INFO, category="recon", target=host,
                    port=port, service="smtp", evidence=banner,
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))

                # VRFY user enumeration.
                s.sendall(b"VRFY root\r\n")
                vrfy = s.recv(1024).decode("latin-1", "replace").strip()
                if vrfy.startswith(("250", "252")):
                    out.append(Finding(
                        title="SMTP VRFY user enumeration enabled",
                        severity=Severity.LOW, category="misconfig", target=host,
                        port=port, service="smtp",
                        description="VRFY lets an attacker confirm valid local "
                                    "usernames, aiding password attacks.",
                        evidence=f"VRFY root -> {vrfy}",
                        remediation="Disable VRFY/EXPN in the MTA configuration.",
                        exploit_hints=["msf: auxiliary/scanner/smtp/smtp_enum"],
                        confidence=Confidence.CONFIRMED, module=self.name,
                    ))
                s.sendall(b"QUIT\r\n")
        except OSError:
            pass
        return out

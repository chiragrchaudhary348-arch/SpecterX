"""FTP enumeration.

Checks that work against ANY FTP server, not just Metasploitable:
  * anonymous login (very common real-world finding)
  * cleartext-protocol warning
  * version-specific backdoor awareness (vsftpd 2.3.4)

Anonymous login is actively verified (CONFIRMED) rather than guessed.
"""
from __future__ import annotations

from typing import Iterable

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register
from ...core.utils import sync_banner


@register
class FtpEnum(Check):
    name = "ftp-enum"
    phase = "enum"
    requires_ports = (21, 2121)
    description = "FTP anonymous login + cleartext + known-backdoor checks."

    def run(self, host: Host) -> Iterable[Finding]:
        findings: list[Finding] = []
        for port in (21, 2121):
            svc = host.service_on(port)
            if not svc:
                continue
            findings.extend(self._check_port(host, port, svc))
        return findings

    def _check_port(self, host, port, svc) -> list[Finding]:
        out: list[Finding] = []
        banner = svc.banner or sync_banner(host.address, port,
                                           self.config.read_timeout)

        # Cleartext protocol note (applies to every plain FTP).
        out.append(Finding(
            title="FTP uses cleartext authentication",
            severity=Severity.LOW, category="misconfig", target=host.address,
            port=port, service="ftp",
            description="Credentials and data traverse the network unencrypted.",
            remediation="Use FTPS/SFTP or restrict FTP to trusted networks.",
            confidence=Confidence.CONFIRMED, module=self.name,
        ))

        # Anonymous login — actually attempt it.
        if self._anonymous_login(host.address, port):
            out.append(Finding(
                title="FTP anonymous login allowed",
                severity=Severity.MEDIUM, category="exposure", target=host.address,
                port=port, service="ftp",
                description="The server accepted anonymous/ftp credentials. "
                            "Unauthenticated users can access the FTP root.",
                evidence="USER anonymous / PASS anonymous -> 230 login ok",
                remediation="Disable anonymous access unless explicitly required.",
                exploit_hints=["ftp <host> (user: anonymous)",
                               "msf: auxiliary/scanner/ftp/anonymous"],
                confidence=Confidence.CONFIRMED, module=self.name,
            ))

        # vsftpd 2.3.4 backdoor (CVE-2011-2523).
        if "vsftpd" in banner.lower() and "2.3.4" in banner:
            out.append(Finding(
                title="vsftpd 2.3.4 backdoor command execution (CVE-2011-2523)",
                severity=Severity.CRITICAL, category="cve", target=host.address,
                port=port, service="ftp", cvss=10.0,
                description="This vsftpd build shipped with a malicious backdoor: a "
                            "username ending in ':)' opens a root shell on port 6200.",
                evidence=banner,
                remediation="Replace with a clean vsftpd build immediately.",
                references=["CVE-2011-2523",
                            "https://nvd.nist.gov/vuln/detail/CVE-2011-2523"],
                exploit_hints=["msf: exploit/unix/ftp/vsftpd_234_backdoor"],
                confidence=Confidence.LIKELY, module=self.name,
            ))
        return out

    def _anonymous_login(self, host: str, port: int) -> bool:
        import socket
        try:
            with socket.create_connection((host, port),
                                          timeout=self.config.read_timeout) as s:
                s.settimeout(self.config.read_timeout)
                s.recv(1024)
                s.sendall(b"USER anonymous\r\n")
                s.recv(1024)
                s.sendall(b"PASS anonymous@test.com\r\n")
                resp = s.recv(1024).decode("latin-1", "replace")
                return resp.startswith("230")
        except OSError:
            return False

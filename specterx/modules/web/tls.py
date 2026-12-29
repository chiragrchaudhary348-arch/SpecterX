"""TLS/SSL configuration assessment.

Inspects the certificate (expiry, self-signed, weak key) and the negotiated
protocol, and probes whether deprecated protocols (SSLv3/TLS1.0/1.1) are accepted.
Works against any TLS service, not only HTTPS.
"""
from __future__ import annotations

import datetime
import socket
import ssl
from typing import Iterable

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register
from ._common import LIKELY_HTTPS, base_urls


def _tls_ports(host: Host) -> list[int]:
    """Ports that negotiated TLS: those detected as https web services plus any
    'likely https' open port (covers non-HTTP TLS services too)."""
    ports = {p for (u, p) in base_urls(host) if u.startswith("https")}
    ports |= {p for p in host.open_ports if p in LIKELY_HTTPS}
    return sorted(ports)


@register
class TlsAudit(Check):
    name = "tls-audit"
    phase = "web"
    description = "Certificate validity and deprecated-protocol detection."

    def applies(self, host: Host) -> bool:
        return bool(_tls_ports(host))

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        for port in _tls_ports(host):
            out.extend(self._audit(host, port))
        return out

    def _audit(self, host, port) -> list[Finding]:
        out: list[Finding] = []
        # Certificate inspection.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host.address, port),
                                          timeout=self.config.read_timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host.hostname
                                     or host.address) as s:
                    cert = s.getpeercert(binary_form=True)
                    proto = s.version()
            out.extend(self._cert_findings(host, port, cert))
            if proto in ("SSLv3", "TLSv1", "TLSv1.1"):
                out.append(Finding(
                    title=f"Deprecated TLS protocol negotiated: {proto}",
                    severity=Severity.MEDIUM, category="owasp-a02",
                    target=host.address, port=port, service="tls",
                    description=f"{proto} is deprecated and vulnerable to known attacks.",
                    evidence=f"Negotiated {proto}",
                    remediation="Disable TLS < 1.2; prefer TLS 1.2/1.3 only.",
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))
        except (OSError, ssl.SSLError):
            return out

        # Explicitly probe legacy protocols.
        for name, const in (("TLSv1", ssl.TLSVersion.TLSv1),
                            ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
            if self._accepts(host.address, port, const):
                out.append(Finding(
                    title=f"Server accepts {name}",
                    severity=Severity.MEDIUM, category="owasp-a02",
                    target=host.address, port=port, service="tls",
                    description=f"The server still accepts {name} connections.",
                    remediation="Disable legacy TLS versions.",
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))
        return out

    def _cert_findings(self, host, port, der: bytes) -> list[Finding]:
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives.asymmetric import rsa
        except Exception:
            return []
        out: list[Finding] = []
        try:
            cert = x509.load_der_x509_certificate(der)
        except Exception:
            return []

        now = datetime.datetime.now(datetime.timezone.utc)
        try:
            not_after = cert.not_valid_after_utc
        except AttributeError:
            not_after = cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
        if not_after < now:
            out.append(Finding(
                title="Expired TLS certificate",
                severity=Severity.MEDIUM, category="owasp-a02",
                target=host.address, port=port, service="tls",
                description=f"Certificate expired on {not_after.date()}.",
                remediation="Renew the certificate.",
                confidence=Confidence.CONFIRMED, module=self.name,
            ))

        if cert.issuer == cert.subject:
            out.append(Finding(
                title="Self-signed TLS certificate",
                severity=Severity.LOW, category="owasp-a02",
                target=host.address, port=port, service="tls",
                description="A self-signed certificate cannot be validated by clients "
                            "and enables trivial MITM.",
                remediation="Use a certificate from a trusted CA.",
                confidence=Confidence.CONFIRMED, module=self.name,
            ))

        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
            out.append(Finding(
                title=f"Weak TLS key size: {key.key_size}-bit RSA",
                severity=Severity.MEDIUM, category="owasp-a02",
                target=host.address, port=port, service="tls",
                description="RSA keys below 2048 bits are considered weak.",
                remediation="Reissue with a >=2048-bit RSA or ECDSA key.",
                confidence=Confidence.CONFIRMED, module=self.name,
            ))
        return out

    def _accepts(self, host, port, version) -> bool:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = version
            ctx.maximum_version = version
        except ValueError:
            return False
        try:
            with socket.create_connection((host, port),
                                          timeout=self.config.read_timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host):
                    return True
        except (OSError, ssl.SSLError):
            return False

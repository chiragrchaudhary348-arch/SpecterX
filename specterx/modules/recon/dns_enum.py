"""DNS reconnaissance.

Runs first. For a hostname target it pulls A/AAAA/MX/NS/TXT/SOA records; for an
IP it does a reverse (PTR) lookup. Results are informational but seed later
phases (e.g. hostname is used as the HTTP Host header). Degrades gracefully when
the target is a bare IP or DNS is unreachable.
"""
from __future__ import annotations

import socket
from typing import Iterable

from ...core.logging import get_logger
from ...core.models import Finding, Host, Severity
from ...core.registry import Check, register

log = get_logger("specterx.recon")

try:
    import dns.resolver
    import dns.reversename
    _HAVE_DNS = True
except Exception:  # pragma: no cover
    _HAVE_DNS = False


def _is_ip(target: str) -> bool:
    try:
        socket.inet_aton(target)
        return True
    except OSError:
        return ":" in target  # crude IPv6 check


@register
class DnsRecon(Check):
    name = "dns-recon"
    phase = "recon"
    description = "Resolve DNS records / reverse PTR for the target."

    def applies(self, host: Host) -> bool:
        return True

    def run(self, host: Host) -> Iterable[Finding]:
        findings: list[Finding] = []
        target = host.address

        # Always try a basic forward/reverse resolution with stdlib.
        if _is_ip(target):
            try:
                name, *_ = socket.gethostbyaddr(target)
                host.hostname = name
                findings.append(Finding(
                    title=f"Reverse DNS: {target} -> {name}",
                    severity=Severity.INFO, category="recon",
                    target=target, evidence=name, confidence=3,
                    module=self.name,
                ))
            except OSError:
                pass
        else:
            try:
                ip = socket.gethostbyname(target)
                host.hostname = target
                host.meta["resolved_ip"] = ip
                findings.append(Finding(
                    title=f"Resolved {target} -> {ip}",
                    severity=Severity.INFO, category="recon",
                    target=target, evidence=ip, confidence=3, module=self.name,
                ))
            except OSError:
                log.warning("could not resolve %s", target)

        if not _HAVE_DNS or _is_ip(target):
            return findings

        # Rich record enumeration via dnspython for hostnames.
        records: dict[str, list[str]] = {}
        for rtype in ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"):
            try:
                ans = dns.resolver.resolve(target, rtype, lifetime=5)
                records[rtype] = [r.to_text() for r in ans]
            except Exception:
                continue
        if records:
            host.meta["dns"] = records
            summary = "; ".join(f"{k}: {', '.join(v)}" for k, v in records.items())
            findings.append(Finding(
                title="DNS records enumerated",
                severity=Severity.INFO, category="recon", target=target,
                description="Collected public DNS records for the target domain.",
                evidence=summary[:600], confidence=3, module=self.name,
            ))
            # SPF/DMARC hygiene (low-value but shows breadth).
            txt = " ".join(records.get("TXT", []))
            if "v=spf1" not in txt:
                findings.append(Finding(
                    title="No SPF record found",
                    severity=Severity.LOW, category="misconfig", target=target,
                    description="Domain has no SPF TXT record; email spoofing is easier.",
                    remediation="Publish an SPF record (v=spf1 ... -all).",
                    confidence=2, module=self.name,
                ))
        return findings

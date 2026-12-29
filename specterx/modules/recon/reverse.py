"""Lightweight passive recon that doesn't touch the target directly.

Currently: geo/ASN-free best-effort notes and a liveness note. Kept separate from
dns_enum so the recon phase stays composable — you can add OSINT sources here
later (crt.sh subdomains, etc.) without disturbing DNS logic.
"""
from __future__ import annotations

from typing import Iterable

from ...core.models import Finding, Host, Severity
from ...core.registry import Check, register


@register
class HostProfile(Check):
    name = "host-profile"
    phase = "recon"
    description = "Summarise what we know about the target before active scanning."

    def applies(self, host: Host) -> bool:
        return True

    def run(self, host: Host) -> Iterable[Finding]:
        note = []
        if host.hostname:
            note.append(f"hostname={host.hostname}")
        if host.meta.get("resolved_ip"):
            note.append(f"ip={host.meta['resolved_ip']}")
        if not note:
            return []
        return [Finding(
            title="Target profile",
            severity=Severity.INFO, category="recon", target=host.address,
            description="Pre-scan target profile.",
            evidence=", ".join(note), confidence=3, module=self.name,
        )]

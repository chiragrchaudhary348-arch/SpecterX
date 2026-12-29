"""subfinder — passive subdomain enumeration.

The attack surface of a domain is rarely one host. subfinder discovers
subdomains from passive sources; SpecterX reports them as recon intel (and
stashes them on the host) so the analyst can point the next scan at the full
surface. Passive only — no brute force, no traffic to the target.
"""
from __future__ import annotations

import ipaddress
from typing import Iterable

from ...core.models import Confidence, Finding, Severity
from ...core.registry import register
from ._base import ExternalTool, have, run_tool


def parse_lines(stdout: str) -> list[str]:
    """One subdomain per line; dedupe, drop blanks/noise."""
    seen: set[str] = set()
    out: list[str] = []
    for line in (stdout or "").splitlines():
        s = line.strip().lower()
        if not s or " " in s or "." not in s:
            continue
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


@register
class Subfinder(ExternalTool):
    name = "subfinder"
    description = "Passive subdomain enumeration (subfinder) — maps the attack surface"
    binary = "subfinder"
    install_hint = ("go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
                    "  —or—  apt install subfinder")
    phase = "recon"

    def _domain(self, host) -> str:
        name = host.hostname or host.address
        try:
            ipaddress.ip_address(name)
            return ""          # it's an IP, not a domain
        except ValueError:
            return name if "." in name else ""

    def applies(self, host) -> bool:
        if not super().applies(host):
            return False
        return bool(self._domain(host))

    def run(self, host) -> Iterable[Finding]:
        domain = self._domain(host)
        if not domain:
            return []
        argv = [self.binary, "-d", domain, "-silent", "-duc"]
        rc, out, _err = run_tool(argv, timeout=max(self.timeout, 180))
        subs = parse_lines(out)
        # Don't count the apex itself as a "discovery".
        subs = [s for s in subs if s != domain]
        if not subs:
            return []
        host.meta["subdomains"] = subs
        sample = ", ".join(subs[:20]) + (" …" if len(subs) > 20 else "")
        return [Finding(
            title=f"{len(subs)} subdomain(s) discovered for {domain}",
            severity=Severity.INFO,
            description=("Passive subdomain enumeration expanded the attack "
                         f"surface. Each is a potential target:\n  {sample}\n\n"
                         "Tip: run a scan against the interesting ones "
                         "(staging/dev/admin hosts are often weakest)."),
            target=host.address,
            confidence=Confidence.CONFIRMED,
            category="recon",
            evidence="\n".join(subs[:100]),
            module=self.name,
        )]

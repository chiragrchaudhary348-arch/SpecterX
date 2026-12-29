"""enum4linux / enum4linux-ng — SMB/NetBIOS enumeration (shares, users, OS,
null-session access)."""
from __future__ import annotations

from typing import Iterable

from ...core.models import Confidence, Finding, Severity
from ...core.registry import register
from ._base import ExternalTool, have, run_tool


@register
class SmbEnum(ExternalTool):
    name = "enum4linux"
    description = "SMB/NetBIOS enumeration (enum4linux-ng) — shares, users, null sessions"
    binary = "enum4linux-ng"      # preferred; falls back to enum4linux
    install_hint = "apt install enum4linux-ng  —or—  enum4linux"
    phase = "enum"
    requires_ports = (139, 445)

    def _which(self) -> str | None:
        return have("enum4linux-ng") or have("enum4linux")

    def available(self) -> bool:
        return self._which() is not None

    def run(self, host) -> Iterable[Finding]:
        tool = self._which()
        if not tool:
            return []
        is_ng = tool.endswith("enum4linux-ng")
        argv = [tool, "-A", host.address] if is_ng else [tool, "-a", host.address]
        rc, out, _err = run_tool(argv, timeout=max(self.timeout, 300))
        if not out.strip():
            return []
        low = out.lower()
        findings: list[Finding] = []

        null_session = ("session check" in low and "ok" in low) or \
                       ("allows sessions using username ''" in low) or \
                       ("server allows sessions using username" in low)
        if null_session:
            findings.append(Finding(
                title="SMB null session / anonymous access allowed",
                severity=Severity.MEDIUM,
                description="The SMB server accepted an anonymous (null) session, "
                            "exposing shares, users or policy information without "
                            "credentials.",
                target=host.address,
                port=445,
                service="smb",
                confidence=Confidence.CONFIRMED,
                category="misconfig",
                evidence="enum4linux null session",
                remediation="Disable anonymous SMB access; restrict null sessions "
                            "(RestrictAnonymous / restrict anonymous = 2).",
                module=self.name,
            ))

        # Always surface the enumeration itself as searchable context.
        snippet = "\n".join(line for line in out.splitlines()
                            if any(k in line.lower() for k in
                                   ("share", "user:", "username", "os:",
                                    "domain", "workgroup")))[:1800]
        findings.append(Finding(
            title="SMB enumeration (enum4linux) results captured",
            severity=Severity.INFO,
            description="enum4linux gathered SMB/NetBIOS information. Review for "
                        "readable shares and valid usernames to target.",
            target=host.address,
            port=445,
            service="smb",
            confidence=Confidence.CONFIRMED,
            category="enum",
            evidence=snippet or "see raw output",
            module=self.name,
        ))
        return findings

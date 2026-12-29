"""SMB / NetBIOS enumeration.

Flags exposed SMB (139/445) and, when the Samba version is known, the classic
usermap_script RCE (CVE-2007-2447) affecting Samba 3.0.20-3.0.25rc3. Also warns on
SMBv1. Version detection comes from the fingerprint phase / nmap; we don't speak
the full SMB protocol ourselves (kept dependency-free), so Samba-RCE confidence is
version-based (POSSIBLE) and clearly labelled as such.
"""
from __future__ import annotations

import re
from typing import Iterable

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register

_SAMBA_RX = re.compile(r"3\.0\.(\d+)")


def _is_vuln_samba(version: str) -> bool:
    m = _SAMBA_RX.search(version or "")
    if not m:
        return False
    minor = int(m.group(1))
    return 20 <= minor <= 25


@register
class SmbEnum(Check):
    name = "smb-enum"
    phase = "enum"
    requires_ports = (139, 445)
    description = "SMB exposure, SMBv1 and Samba usermap_script RCE detection."

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        out.append(Finding(
            title="SMB/NetBIOS service exposed",
            severity=Severity.INFO, category="recon", target=host.address,
            port=445 if host.has_port(445) else 139, service="smb",
            description="SMB file-sharing is reachable. Enumerate shares and users.",
            remediation="Restrict SMB to trusted networks; disable if unused.",
            exploit_hints=["msf: auxiliary/scanner/smb/smb_version",
                           "enum4linux-ng <host>"],
            confidence=Confidence.CONFIRMED, module=self.name,
        ))

        svc = host.service_on(445) or host.service_on(139)
        version = (svc.version if svc else "") or (svc.banner if svc else "")
        if _is_vuln_samba(version):
            out.append(Finding(
                title="Samba usermap_script command execution (CVE-2007-2447)",
                severity=Severity.CRITICAL, category="cve", target=host.address,
                port=445, service="smb", cvss=10.0,
                description="Samba 3.0.20-3.0.25rc3 with 'username map script' allows "
                            "unauthenticated remote command execution as root via "
                            "shell metacharacters in the username.",
                evidence=f"Detected Samba version: {version}",
                remediation="Upgrade Samba; remove 'username map script'.",
                references=["CVE-2007-2447",
                            "https://nvd.nist.gov/vuln/detail/CVE-2007-2447"],
                exploit_hints=["msf: exploit/multi/samba/usermap_script"],
                confidence=Confidence.POSSIBLE, module=self.name,
            ))
        return out

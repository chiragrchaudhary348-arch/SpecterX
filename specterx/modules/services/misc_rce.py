"""Miscellaneous high-impact services: distccd, UnrealIRCd backdoor, Java RMI,
VNC, X11, NFS. These round out the 'known dangerous service' coverage and are
common on real networks, not just lab images.
"""
from __future__ import annotations

from typing import Iterable

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register
from ...core.utils import send_recv, sync_banner


@register
class MiscRceEnum(Check):
    name = "misc-rce-enum"
    phase = "enum"
    requires_ports = (3632, 6667, 1099, 5900, 6000, 2049, 8787)
    description = "distccd, UnrealIRCd, Java RMI, VNC, X11 and NFS exposure."

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []

        if host.has_port(3632):
            out.append(Finding(
                title="distccd exposed (CVE-2004-2687 remote code execution)",
                severity=Severity.CRITICAL, category="cve", target=host.address,
                port=3632, service="distccd", cvss=9.3,
                description="distcc's daemon allows remote command execution when "
                            "reachable, regardless of access controls.",
                remediation="Disable distccd or firewall it to the build cluster.",
                references=["CVE-2004-2687"],
                exploit_hints=["msf: exploit/unix/misc/distcc_exec"],
                confidence=Confidence.POSSIBLE, module=self.name,
            ))

        if host.has_port(6667):
            banner = sync_banner(host.address, 6667, self.config.read_timeout,
                                 b"USER a a a a\r\nNICK a\r\n")
            svc = host.service_on(6667)
            text = (banner + " " + (svc.banner if svc else "")).lower()
            if "unreal" in text:
                out.append(Finding(
                    title="UnrealIRCd backdoor (CVE-2010-2075)",
                    severity=Severity.CRITICAL, category="cve", target=host.address,
                    port=6667, service="irc", cvss=10.0,
                    description="The UnrealIRCd 3.2.8.1 distribution was trojaned to "
                                "execute arbitrary commands sent after 'AB;'.",
                    evidence=banner[:160],
                    remediation="Replace with a verified UnrealIRCd build.",
                    references=["CVE-2010-2075"],
                    exploit_hints=["msf: exploit/unix/irc/unreal_ircd_3281_backdoor"],
                    confidence=Confidence.LIKELY, module=self.name,
                ))
            else:
                out.append(Finding(
                    title="IRC service exposed", severity=Severity.INFO,
                    category="recon", target=host.address, port=6667,
                    service="irc", evidence=banner[:160],
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))

        if host.has_port(1099):
            out.append(Finding(
                title="Java RMI registry exposed",
                severity=Severity.HIGH, category="misconfig", target=host.address,
                port=1099, service="java-rmi", cvss=7.5,
                description="An exposed RMI registry often permits remote class "
                            "loading, leading to code execution.",
                remediation="Restrict RMI; disable remote class loading.",
                exploit_hints=["msf: exploit/multi/misc/java_rmi_server"],
                confidence=Confidence.POSSIBLE, module=self.name,
            ))

        if host.has_port(5900):
            out.append(Finding(
                title="VNC remote desktop exposed",
                severity=Severity.MEDIUM, category="exposure", target=host.address,
                port=5900, service="vnc",
                description="VNC is reachable. Weak/blank passwords are common and "
                            "VNC auth is brute-forceable.",
                remediation="Require strong auth, tunnel VNC over SSH/VPN.",
                exploit_hints=["msf: auxiliary/scanner/vnc/vnc_login",
                               "msf: auxiliary/scanner/vnc/vnc_none_auth"],
                confidence=Confidence.CONFIRMED, module=self.name,
            ))

        if host.has_port(6000):
            out.append(Finding(
                title="X11 server exposed (possible unauthenticated access)",
                severity=Severity.HIGH, category="exposure", target=host.address,
                port=6000, service="x11",
                description="An open X11 server can allow keystroke logging and "
                            "screen capture if access control is disabled (xhost +).",
                remediation="Disable TCP listening for X11; use 'xhost -'.",
                exploit_hints=["msf: auxiliary/scanner/x11/open_x11"],
                confidence=Confidence.POSSIBLE, module=self.name,
            ))

        if host.has_port(2049):
            out.append(Finding(
                title="NFS export service exposed",
                severity=Severity.MEDIUM, category="exposure", target=host.address,
                port=2049, service="nfs",
                description="NFS is reachable; world-readable/writable exports leak "
                            "or allow tampering with files.",
                remediation="Restrict exports (no_root_squash off), limit by host.",
                exploit_hints=["showmount -e <host>",
                               "msf: auxiliary/scanner/nfs/nfsmount"],
                confidence=Confidence.CONFIRMED, module=self.name,
            ))
        return out

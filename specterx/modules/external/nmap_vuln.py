"""nmap NSE vulnerability scripts.

Runs ``nmap --script vuln`` against the ports SpecterX already found open, and
turns each script result into a Finding. Scripts that report a confirmed
``VULNERABLE`` state become HIGH/CRITICAL; "LIKELY VULNERABLE" stays MEDIUM.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Iterable

from ...core.models import Confidence, Finding, Severity
from ...core.registry import register
from ._base import ExternalTool, run_tool

_CVE_RE = re.compile(r"CVE[-_]\d{4}[-_]\d{4,7}", re.I)


def parse_nmap_xml(xml_text: str) -> list[dict]:
    """Extract (port, script-id, output) rows from nmap XML, both per-port
    scripts and host-level <hostscript> output."""
    rows: list[dict] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return rows
    for host in root.iter("host"):
        for port in host.iter("port"):
            portid = port.get("portid")
            try:
                pnum = int(portid) if portid else None
            except ValueError:
                pnum = None
            for scr in port.findall("script"):
                rows.append({
                    "port": pnum,
                    "id": scr.get("id") or "",
                    "output": (scr.get("output") or "").strip(),
                })
        for hs in host.findall("hostscript"):
            for scr in hs.findall("script"):
                rows.append({
                    "port": None,
                    "id": scr.get("id") or "",
                    "output": (scr.get("output") or "").strip(),
                })
    return rows


def _grade(output: str) -> Severity | None:
    up = output.upper()
    if "LIKELY VULNERABLE" in up:
        return Severity.MEDIUM
    if "VULNERABLE" in up:
        return Severity.HIGH
    return None  # not a vuln result — skip to avoid noise


@register
class NmapVuln(ExternalTool):
    name = "nmap-vuln"
    description = "nmap NSE 'vuln' scripts against discovered open ports"
    binary = "nmap"
    install_hint = "apt install nmap"
    phase = "vuln"

    def applies(self, host) -> bool:
        if not super().applies(host):
            return False
        return bool(host.open_ports)

    def run(self, host) -> Iterable[Finding]:
        ports = ",".join(str(p) for p in host.open_ports)
        if not ports:
            return []
        out_file = self._tmp(".xml")
        argv = [
            self.binary, "-sV", "--script", "vuln",
            "-p", ports, "-Pn", "-T4",
            "-oX", str(out_file),
            host.address,
        ]
        run_tool(argv, timeout=max(self.timeout, 600))
        try:
            xml_text = out_file.read_text(errors="replace")
        except OSError:
            xml_text = ""
        finally:
            try:
                out_file.unlink()
            except OSError:
                pass

        findings: list[Finding] = []
        for r in parse_nmap_xml(xml_text):
            sev = _grade(r["output"])
            if sev is None:
                continue
            cves = sorted(set(m.upper().replace("_", "-")
                              for m in _CVE_RE.findall(r["output"])))
            refs = [f"https://nvd.nist.gov/vuln/detail/{c}" for c in cves]
            first_line = r["output"].splitlines()[0] if r["output"] else r["id"]
            findings.append(Finding(
                title=f"nmap {r['id']}: {first_line[:100]}",
                severity=sev,
                description=r["output"][:1500],
                target=host.address,
                port=r["port"],
                confidence=Confidence.LIKELY,
                category="nmap-nse",
                evidence=r["id"],
                references=refs,
                exploit_hints=[f"searchsploit {c}" for c in cves],
                module=self.name,
            ))
        return findings

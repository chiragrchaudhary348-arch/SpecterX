"""Optional nmap integration.

If nmap is on the PATH and the user hasn't disabled it, SpecterX shells out for a
service/version scan (-sV) on the ports *we already found open*. nmap's version
DB is far richer than our regex fingerprints, so when present it upgrades the
accuracy of everything downstream (CVE matching, known-vuln signatures).

If nmap is absent the pure-Python fingerprinter is authoritative — the tool still
works end to end. This check never raises; it only enriches.
"""
from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import Iterable

from ...core.logging import get_logger
from ...core.models import Finding, Host, Service
from ...core.registry import Check, register

log = get_logger("specterx.nmap")


@register
class NmapServiceScan(Check):
    name = "nmap-version"
    phase = "fingerprint"
    description = "Use nmap -sV for authoritative service/version detection (if installed)."

    def applies(self, host: Host) -> bool:
        return (self.config.use_nmap
                and bool(host.open_ports)
                and shutil.which("nmap") is not None)

    def run(self, host: Host) -> Iterable[Finding]:
        ports = ",".join(str(p) for p in host.open_ports)
        cmd = ["nmap", "-sV", "-Pn", "-T4", "--version-intensity", "5",
               "-p", ports, "-oX", "-", host.address]
        try:
            out = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=300).stdout
        except (subprocess.TimeoutExpired, OSError) as e:
            log.warning("nmap failed: %s", e)
            return []
        return self._parse_xml(out, host)

    def _parse_xml(self, xml: str, host: Host) -> list[Finding]:
        try:
            root = ET.fromstring(xml)
        except ET.ParseError:
            return []
        count = 0
        for port_el in root.iter("port"):
            state = port_el.find("state")
            if state is None or state.get("state") != "open":
                continue
            portid = int(port_el.get("portid"))
            proto = port_el.get("protocol", "tcp")
            svc_el = port_el.find("service")
            svc = host.services.get(f"{portid}/{proto}") or Service(
                port=portid, proto=proto)
            if svc_el is not None:
                svc.name = svc_el.get("name", svc.name) or svc.name
                prod = svc_el.get("product", "")
                ver = svc_el.get("version", "")
                if prod:
                    svc.product = prod
                if ver:
                    svc.version = ver
                cpe_el = svc_el.find("cpe")
                if cpe_el is not None and cpe_el.text:
                    svc.cpe = cpe_el.text
                extra = svc_el.get("extrainfo", "")
                if extra:
                    svc.extra["nmap_extra"] = extra
                count += 1
            host.add_service(svc)
        # OS guess from nmap if available.
        os_el = root.find(".//osmatch")
        if os_el is not None:
            host.os_guess = os_el.get("name", host.os_guess)
        log.info("%s: nmap refined %d services", host.address, count)
        return []  # enrichment only; the fingerprint summary reports services

"""testssl.sh — deep TLS/SSL assessment.

SpecterX's own TLS check is a quick sanity pass; testssl.sh is the industry
reference for protocol/cipher/known-vuln coverage (Heartbleed, ROBOT, POODLE,
BEAST, weak ciphers, cert issues...). We run it per HTTPS service and map its
severity ratings onto SpecterX's.
"""
from __future__ import annotations

import json
from typing import Iterable

from ...core.models import Confidence, Finding, Severity
from ...core.registry import register
from ._base import WebTool, have, run_tool

_SEV = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}
# Everything below LOW (OK, INFO, WARN, DEBUG) is context noise — dropped.


def parse_testssl(raw: str) -> list[dict]:
    """testssl.sh --jsonfile emits a JSON array of finding objects."""
    raw = (raw or "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except ValueError:
        return []
    if isinstance(data, dict):            # some versions wrap in an object
        data = data.get("scanResult") or data.get("findings") or []
    rows: list[dict] = []
    for r in data if isinstance(data, list) else []:
        if not isinstance(r, dict):
            continue
        sev = str(r.get("severity") or "").upper()
        if sev not in _SEV:
            continue
        rows.append({
            "id": r.get("id") or "",
            "severity": sev,
            "finding": (r.get("finding") or "").strip(),
            "cve": r.get("cve") or "",
        })
    return rows


@register
class TestSSL(WebTool):
    name = "testssl"
    description = "Deep TLS/SSL audit (testssl.sh) — protocols, ciphers, Heartbleed/ROBOT/POODLE"
    binary = "testssl.sh"
    install_hint = "apt install testssl.sh  —or—  git clone testssl/testssl.sh"

    def _which(self) -> str | None:
        return have("testssl.sh") or have("testssl")

    def available(self) -> bool:
        return self._which() is not None

    def scan_url(self, host, url, port) -> Iterable[Finding]:
        if not url.lower().startswith("https"):
            return []   # TLS audit only applies to TLS services
        tool = self._which()
        if not tool:
            return []
        out_file = self._tmp(".json")
        argv = [
            tool, "--quiet", "--color", "0",
            "--jsonfile", str(out_file),
            "--severity", "LOW",
            f"{host.address}:{port}",
        ]
        run_tool(argv, timeout=max(self.timeout, 400))
        try:
            raw = out_file.read_text(errors="replace")
        except OSError:
            raw = ""
        finally:
            try:
                out_file.unlink()
            except OSError:
                pass

        findings: list[Finding] = []
        for r in parse_testssl(raw):
            cves = [c for c in str(r["cve"]).split() if c.upper().startswith("CVE")]
            findings.append(Finding(
                title=f"TLS: {r['finding'][:110]}" if r["finding"] else f"TLS issue ({r['id']})",
                severity=_SEV[r["severity"]],
                description=f"{r['id']}: {r['finding']}",
                target=host.address,
                port=port,
                service="https",
                confidence=Confidence.CONFIRMED,
                category="tls",
                evidence=r["id"],
                references=[f"https://nvd.nist.gov/vuln/detail/{c}" for c in cves],
                module=self.name,
            ))
        return findings

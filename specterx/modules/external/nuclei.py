"""nuclei — community template-based vulnerability scanner.

This single integration is what fixes "SpecterX finds nothing on real websites":
nuclei ships thousands of maintained templates (CVEs, exposures, misconfigs,
default creds, takeovers...). We run it per web service, parse its JSONL stream,
and turn every match into a native SpecterX Finding with the right severity so it
lands in the same unified, ranked report as everything else.
"""
from __future__ import annotations

import json
from typing import Iterable

from ...core.models import Confidence, Finding, Severity
from ...core.registry import register
from ._base import WebTool, run_tool

_SEV = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "unknown": Severity.INFO,
}


def parse_nuclei(stdout: str) -> list[dict]:
    """Parse nuclei JSONL (one JSON object per line) into normalised dicts.

    Tolerant of both the modern (``matched-at``, ``template-id``) and older
    (``matched_at``, ``templateID``) field spellings, and skips any non-JSON
    noise lines so a stray banner never breaks parsing.
    """
    rows: list[dict] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line or line[0] != "{":
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        info = obj.get("info") or {}
        cls = info.get("classification") or {}

        cve = ""
        cids = cls.get("cve-id") or cls.get("cve_id")
        if isinstance(cids, list):
            cve = ", ".join(str(c) for c in cids if c)
        elif isinstance(cids, str):
            cve = cids

        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        refs = [r for r in refs if isinstance(r, str) and r]

        cvss = cls.get("cvss-score") or cls.get("cvss_score")
        try:
            cvss = float(cvss) if cvss is not None else None
        except (TypeError, ValueError):
            cvss = None

        rows.append({
            "template": obj.get("template-id") or obj.get("templateID") or "",
            "name": info.get("name") or obj.get("template-id") or "nuclei match",
            "severity": str(info.get("severity") or "info").lower(),
            "matched": (obj.get("matched-at") or obj.get("matched_at")
                        or obj.get("host") or ""),
            "description": info.get("description") or "",
            "cve": cve,
            "cvss": cvss,
            "references": refs,
            "type": obj.get("type") or "",
        })
    return rows


@register
class Nuclei(WebTool):
    name = "nuclei"
    description = "Template-based vulnerability scanner (nuclei) — thousands of community checks"
    binary = "nuclei"
    install_hint = ("go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
                    "  —or—  apt install nuclei")

    def scan_url(self, host, url, port) -> Iterable[Finding]:
        argv = [
            self.binary, "-u", url,
            "-jsonl", "-silent",
            "-duc",                 # don't phone home / auto-update mid-scan
            "-timeout", "10",
            "-retries", "1",
            "-no-color",
        ]
        if self.config.aggressive:
            argv += ["-rl", "150"]                 # faster, all severities
        else:
            argv += ["-rl", "50",
                     "-severity", "low,medium,high,critical"]  # skip info noise

        # nuclei can legitimately run for a while; give it headroom.
        rc, out, _err = run_tool(argv, timeout=max(self.timeout, 600))

        findings: list[Finding] = []
        for r in parse_nuclei(out):
            sev = _SEV.get(r["severity"], Severity.INFO)
            title = r["name"] + (f" ({r['cve']})" if r["cve"] else "")
            hints = [f"searchsploit {r['cve']}"] if r["cve"] else []
            findings.append(Finding(
                title=title,
                severity=sev,
                description=r["description"] or f"nuclei template '{r['template']}' matched.",
                target=host.address,
                port=port,
                service="http",
                confidence=Confidence.CONFIRMED,   # nuclei actively matched it
                category="nuclei",
                evidence=r["matched"],
                references=r["references"],
                exploit_hints=hints,
                cvss=r["cvss"],
                module=self.name,
            ))
        return findings

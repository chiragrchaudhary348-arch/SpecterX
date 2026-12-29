"""wpscan — WordPress vulnerability scanner.

Runs only in --aggressive mode (it is noisy and WordPress-specific). Parses the
JSON report for core/theme/plugin vulnerabilities and interesting findings.
An optional API token (--wpscan-token) unlocks the full vuln database.
"""
from __future__ import annotations

import json
from typing import Iterable

from ...core.models import Confidence, Finding, Severity
from ...core.registry import register
from ._base import WebTool, run_tool


def _collect_vulns(node, source: str, out: list[dict]) -> None:
    """Recursively harvest any 'vulnerabilities' lists from the wpscan tree."""
    if isinstance(node, dict):
        for v in node.get("vulnerabilities") or []:
            if isinstance(v, dict):
                refs = v.get("references") or {}
                urls = list(refs.get("url") or [])
                cves = [f"CVE-{c}" for c in (refs.get("cve") or [])]
                out.append({
                    "title": v.get("title") or "WordPress vulnerability",
                    "source": source,
                    "cves": cves,
                    "urls": urls + [f"https://nvd.nist.gov/vuln/detail/{c}" for c in cves],
                })
        for key, child in node.items():
            if key == "vulnerabilities":
                continue
            if isinstance(child, dict):
                label = source if source else key
                _collect_vulns(child, label if source else key, out)


def parse_wpscan(raw: str) -> dict:
    raw = raw.strip()
    if not raw:
        return {"vulns": [], "interesting": [], "wordpress": False}
    try:
        data = json.loads(raw)
    except ValueError:
        return {"vulns": [], "interesting": [], "wordpress": False}

    vulns: list[dict] = []
    # Core version
    if isinstance(data.get("version"), dict):
        _collect_vulns(data["version"], "WordPress core", vulns)
    # Theme(s)
    for key in ("main_theme", "themes"):
        if isinstance(data.get(key), dict):
            _collect_vulns(data[key], "theme", vulns)
    # Plugins
    if isinstance(data.get("plugins"), dict):
        for pname, pdata in data["plugins"].items():
            if isinstance(pdata, dict):
                _collect_vulns(pdata, f"plugin:{pname}", vulns)

    interesting = []
    for f in data.get("interesting_findings") or []:
        if isinstance(f, dict) and f.get("to_s"):
            interesting.append({"msg": f["to_s"], "url": f.get("url") or ""})

    wordpress = bool(data.get("version") or data.get("main_theme")
                     or data.get("plugins"))
    return {"vulns": vulns, "interesting": interesting, "wordpress": wordpress}


@register
class WPScan(WebTool):
    name = "wpscan"
    description = "WordPress vulnerability scanner (wpscan) — core, themes, plugins"
    binary = "wpscan"
    install_hint = "gem install wpscan  —or—  apt install wpscan"
    aggressive = True

    def scan_url(self, host, url, port) -> Iterable[Finding]:
        argv = [
            self.binary, "--url", url,
            "--format", "json", "--no-banner",
            "--random-user-agent",
            "--disable-tls-checks",
            "--enumerate", "vp,vt,cb",
        ]
        token = getattr(self.config, "wpscan_api_token", "") or ""
        if token:
            argv += ["--api-token", token]

        rc, out, _err = run_tool(argv, timeout=max(self.timeout, 600))
        report = parse_wpscan(out)
        findings: list[Finding] = []
        if not report["wordpress"]:
            return findings  # not WordPress — nothing to say

        for v in report["vulns"]:
            cve_str = (" (" + ", ".join(v["cves"]) + ")") if v["cves"] else ""
            findings.append(Finding(
                title=f"[{v['source']}] {v['title']}{cve_str}",
                severity=Severity.HIGH,
                description=f"wpscan reported a known vulnerability in {v['source']}.",
                target=host.address,
                port=port,
                service="http",
                confidence=Confidence.LIKELY,   # version-inferred
                category="wordpress",
                evidence=v["source"],
                references=[u for u in v["urls"] if isinstance(u, str)],
                exploit_hints=[f"searchsploit {c}" for c in v["cves"]],
                module=self.name,
            ))
        for f in report["interesting"]:
            findings.append(Finding(
                title=f"WordPress: {f['msg'][:110]}",
                severity=Severity.INFO,
                description=f["msg"],
                target=host.address,
                port=port,
                service="http",
                confidence=Confidence.CONFIRMED,
                category="wordpress",
                evidence=f.get("url", ""),
                module=self.name,
            ))
        return findings

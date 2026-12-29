"""Lightweight web-recon tools: whatweb (tech fingerprinting) and wafw00f
(WAF detection). These add context the analyst would otherwise gather by hand
and help later decisions (e.g. a detected WordPress lights up wpscan)."""
from __future__ import annotations

import json
from typing import Iterable

from ...core.models import Confidence, Finding, Severity
from ...core.registry import register
from ._base import WebTool, run_tool


def parse_whatweb(stdout: str) -> list[dict]:
    """whatweb --log-json emits one JSON object per target."""
    rows: list[dict] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line or line[0] != "{":
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            rows.append(obj)
    return rows


def _tech_summary(plugins: dict) -> tuple[list[str], list[str]]:
    """Return (tech strings, interesting-version strings)."""
    techs: list[str] = []
    versioned: list[str] = []
    for name, data in (plugins or {}).items():
        ver = ""
        if isinstance(data, dict):
            v = data.get("version")
            if isinstance(v, list) and v:
                ver = str(v[0])
            elif isinstance(v, str):
                ver = v
        techs.append(f"{name} {ver}".strip())
        if ver:
            versioned.append(f"{name} {ver}")
    return techs, versioned


@register
class WhatWeb(WebTool):
    name = "whatweb"
    description = "Technology fingerprinting (whatweb) — CMS, server, frameworks, versions"
    binary = "whatweb"
    install_hint = "apt install whatweb"

    def scan_url(self, host, url, port) -> Iterable[Finding]:
        argv = [self.binary, "--color=never", "-a", "3",
                "--log-json=-", "--no-errors", url]
        rc, out, _err = run_tool(argv, timeout=max(self.timeout, 120))
        findings: list[Finding] = []
        for obj in parse_whatweb(out):
            plugins = obj.get("plugins") or {}
            techs, versioned = _tech_summary(plugins)
            if not techs:
                continue
            # Record for downstream decisions (e.g. wpscan when WordPress seen).
            host.meta.setdefault("tech", [])
            for t in techs:
                if t not in host.meta["tech"]:
                    host.meta["tech"].append(t)
            findings.append(Finding(
                title=f"Technologies: {', '.join(sorted(techs)[:12])}",
                severity=Severity.INFO,
                description="whatweb fingerprint. Versioned components are worth "
                            "checking against known CVEs:\n  " +
                            "\n  ".join(sorted(versioned)) if versioned else
                            "whatweb technology fingerprint.",
                target=host.address,
                port=port,
                service="http",
                confidence=Confidence.CONFIRMED,
                category="recon",
                evidence=", ".join(sorted(techs)),
                module=self.name,
            ))
        return findings


def parse_wafw00f(raw: str) -> list[str]:
    """Return detected firewall names from wafw00f JSON output."""
    raw = raw.strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except ValueError:
        return []
    rows = data if isinstance(data, list) else [data]
    out: list[str] = []
    for r in rows:
        if isinstance(r, dict) and r.get("detected") and r.get("firewall"):
            fw = r["firewall"]
            man = r.get("manufacturer") or ""
            out.append(f"{fw} ({man})".strip() if man and man != "Unknown" else fw)
    return out


@register
class Wafw00f(WebTool):
    name = "wafw00f"
    description = "Web Application Firewall detection (wafw00f)"
    binary = "wafw00f"
    install_hint = "pip install wafw00f  —or—  apt install wafw00f"

    def scan_url(self, host, url, port) -> Iterable[Finding]:
        out_file = self._tmp(".json")
        argv = [self.binary, url, "-a", "-f", "json", "-o", str(out_file)]
        run_tool(argv, timeout=max(self.timeout, 90))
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
        for fw in parse_wafw00f(raw):
            host.meta["waf"] = fw
            findings.append(Finding(
                title=f"WAF detected: {fw}",
                severity=Severity.INFO,
                description=f"A Web Application Firewall ({fw}) is in front of this "
                            "service. Noisy active checks may be blocked or "
                            "rate-limited; tune payloads accordingly.",
                target=host.address,
                port=port,
                service="http",
                confidence=Confidence.CONFIRMED,
                category="recon",
                evidence=fw,
                module=self.name,
            ))
        return findings

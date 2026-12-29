"""nikto — classic web-server scanner (outdated software, dangerous files,
misconfigurations, exposed admin interfaces)."""
from __future__ import annotations

import json
from typing import Iterable

from ...core.models import Confidence, Finding, Severity
from ...core.registry import register
from ._base import WebTool, run_tool


def parse_nikto(raw: str) -> list[dict]:
    """Pull vulnerability entries out of nikto JSON, tolerant of the handful of
    shapes nikto has shipped (a single host object, or a list of them)."""
    rows: list[dict] = []
    raw = raw.strip()
    if not raw:
        return rows
    try:
        data = json.loads(raw)
    except ValueError:
        return rows

    hosts = data if isinstance(data, list) else [data]
    for h in hosts:
        if not isinstance(h, dict):
            continue
        for v in h.get("vulnerabilities", []) or []:
            if not isinstance(v, dict):
                continue
            rows.append({
                "id": str(v.get("id") or ""),
                "method": v.get("method") or "GET",
                "url": v.get("url") or "/",
                "msg": (v.get("msg") or v.get("message") or "").strip(),
                "references": [v["references"]] if isinstance(v.get("references"), str)
                              else list(v.get("references") or []),
            })
    return rows


# Keywords that promote an otherwise-low nikto note to a higher severity.
_HIGH = ("sql", "remote file", "rce", "command execution", "shell",
         "default account", "default admin", "backdoor")
_MED = ("outdated", "osvdb", "directory indexing", "phpinfo", "traversal",
        "upload", "exposed", "config", ".git", ".env", "backup")


def _grade(msg: str) -> Severity:
    low = msg.lower()
    if any(k in low for k in _HIGH):
        return Severity.HIGH
    if any(k in low for k in _MED):
        return Severity.MEDIUM
    return Severity.LOW


@register
class Nikto(WebTool):
    name = "nikto"
    description = "Web server scanner (nikto) — outdated software, dangerous files, misconfig"
    binary = "nikto"
    install_hint = "apt install nikto"

    def scan_url(self, host, url, port) -> Iterable[Finding]:
        out_file = self._tmp(".json")
        argv = [
            self.binary, "-h", url,
            "-Format", "json", "-output", str(out_file),
            "-nointeractive", "-ask", "no",
            "-maxtime", str(max(self.timeout, 300)),
        ]
        run_tool(argv, timeout=max(self.timeout, 360))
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
        for r in parse_nikto(raw):
            if not r["msg"]:
                continue
            findings.append(Finding(
                title=f"nikto: {r['msg'][:120]}",
                severity=_grade(r["msg"]),
                description=r["msg"],
                target=host.address,
                port=port,
                service="http",
                confidence=Confidence.LIKELY,
                category="nikto",
                evidence=f"{r['method']} {r['url']}",
                references=[x for x in r["references"] if isinstance(x, str)],
                module=self.name,
            ))
        return findings

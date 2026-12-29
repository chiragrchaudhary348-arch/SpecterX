"""sqlmap — automated SQL injection detection/confirmation.

Runs only in --aggressive mode. It crawls the target, auto-answers prompts
(--batch) and reports any injectable parameters sqlmap actually confirmed. We
keep it to detection/confirmation (no --dump, no OS shell) — the goal is a
trustworthy CONFIRMED finding, not data exfiltration.
"""
from __future__ import annotations

import re
from typing import Iterable

from ...core.models import Confidence, Finding, Severity
from ...core.registry import register
from ._base import WebTool, run_tool

_PARAM_RE = re.compile(r"^\s*Parameter:\s*(.+?)\s*$", re.M)
_INJECTION = "sqlmap identified the following injection point"
_DBMS_RE = re.compile(r"back-end DBMS:\s*(.+)", re.I)


def parse_sqlmap(stdout: str) -> dict:
    """Return {'vulnerable': bool, 'parameters': [...], 'dbms': str}."""
    vulnerable = _INJECTION in stdout
    params: list[str] = []
    if vulnerable:
        params = [m.strip() for m in _PARAM_RE.findall(stdout)]
    dbms = ""
    m = _DBMS_RE.search(stdout)
    if m:
        dbms = m.group(1).strip().splitlines()[0]
    # Dedupe while preserving order
    seen = set()
    uniq = [p for p in params if not (p in seen or seen.add(p))]
    return {"vulnerable": vulnerable, "parameters": uniq, "dbms": dbms}


@register
class SQLMap(WebTool):
    name = "sqlmap"
    description = "Automated SQL injection detection (sqlmap) — confirmed injections"
    binary = "sqlmap"
    install_hint = "apt install sqlmap  —or—  pip install sqlmap"
    aggressive = True

    def scan_url(self, host, url, port) -> Iterable[Finding]:
        argv = [
            self.binary, "-u", url,
            "--batch", "--random-agent",
            "--level", "2", "--risk", "1",
            "--crawl", "2", "--forms",
            "--flush-session", "--disable-coloring",
            "--timeout", "15", "--retries", "1",
        ]
        rc, out, _err = run_tool(argv, timeout=max(self.timeout, 600))
        report = parse_sqlmap(out)
        if not report["vulnerable"]:
            return []

        params = ", ".join(report["parameters"]) or "one or more parameters"
        dbms = f" Back-end DBMS: {report['dbms']}." if report["dbms"] else ""
        return [Finding(
            title=f"SQL injection confirmed by sqlmap ({params})",
            severity=Severity.CRITICAL,
            description=("sqlmap confirmed an exploitable SQL injection point. "
                         f"Injectable: {params}.{dbms} This allows database "
                         "read/modify and often full compromise."),
            target=host.address,
            port=port,
            service="http",
            confidence=Confidence.CONFIRMED,
            category="owasp-a03",
            evidence=url,
            references=["https://owasp.org/Top10/A03_2021-Injection/"],
            exploit_hints=[f"sqlmap -u '{url}' --batch --dbs  # enumerate (authorised only)"],
            cvss=9.8,
            module=self.name,
        )]

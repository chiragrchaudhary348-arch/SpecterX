"""ffuf — fast web content discovery.

Complements SpecterX's built-in directory scan with a high-speed fuzzer and
whatever wordlist the analyst supplies (``--dir-wordlist``), falling back to the
bundled list. Aggressive-only, since it is noisy. Sensitive hits (.git, .env,
admin, backups) are promoted in severity.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

from ...core.models import Confidence, Finding, Severity
from ...core.registry import register
from ._base import WebTool, run_tool

_SENSITIVE = (".git", ".env", ".svn", "admin", "backup", ".sql", "config",
              "phpinfo", "wp-admin", "wp-config", ".bak", "dump", "secret",
              ".htpasswd", "id_rsa", "credential")


def parse_ffuf(raw: str) -> list[dict]:
    raw = (raw or "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except ValueError:
        return []
    out: list[dict] = []
    for r in data.get("results") or []:
        if isinstance(r, dict):
            out.append({
                "url": r.get("url") or "",
                "status": r.get("status"),
                "length": r.get("length"),
                "word": (r.get("input") or {}).get("FUZZ", ""),
            })
    return out


def _grade(url: str, status) -> Severity:
    low = url.lower()
    if any(k in low for k in _SENSITIVE):
        return Severity.HIGH
    if status in (401, 403):
        return Severity.LOW      # exists but protected — still worth noting
    return Severity.INFO


@register
class Ffuf(WebTool):
    name = "ffuf"
    description = "Fast web content discovery (ffuf) — directories, files, hidden paths"
    binary = "ffuf"
    install_hint = "apt install ffuf  —or—  go install github.com/ffuf/ffuf/v2@latest"
    aggressive = True

    def _wordlist(self) -> str:
        if self.config.dir_wordlist and Path(self.config.dir_wordlist).exists():
            return self.config.dir_wordlist
        return str(Path(__file__).resolve().parents[2]
                   / "data" / "wordlists" / "common.txt")

    def scan_url(self, host, url, port) -> Iterable[Finding]:
        out_file = self._tmp(".json")
        base = url.rstrip("/")
        argv = [
            self.binary, "-u", f"{base}/FUZZ",
            "-w", self._wordlist(),
            "-mc", "200,204,301,302,307,401,403,405",
            "-of", "json", "-o", str(out_file),
            "-s", "-t", "40", "-timeout", "10",
            "-ac",   # auto-calibrate to filter soft-404s
        ]
        run_tool(argv, timeout=max(self.timeout, 300))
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
        for r in parse_ffuf(raw):
            if not r["url"]:
                continue
            st = f" [HTTP {r['status']}]" if r["status"] else ""
            findings.append(Finding(
                title=f"Discovered path: /{r['word']}{st}",
                severity=_grade(r["url"], r["status"]),
                description=f"ffuf found an accessible path (length {r['length']}).",
                target=host.address,
                port=port,
                service="http",
                confidence=Confidence.CONFIRMED,
                category="exposure",
                evidence=r["url"],
                module=self.name,
            ))
        return findings

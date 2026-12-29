"""Content / directory discovery.

A concurrent path brute-forcer. To avoid false positives on servers that return
200 for everything ("soft 404s"), it first fingerprints the response to a random
non-existent path and filters out matches of the same size/status. Capped by
config.max_dir_requests so a demo stays quick.
"""
from __future__ import annotations

import concurrent.futures
import random
import string
from pathlib import Path
from typing import Iterable

import httpx

from ...core.logging import get_logger
from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register
from ._common import base_urls, client

log = get_logger("specterx.web")

_SENSITIVE = {".git", ".env", ".htpasswd", "backup", "config", "secret",
              "shell.php", "cmd.php", "phpinfo", ".svn"}


@register
class DirScan(Check):
    name = "dir-scan"
    phase = "web"
    description = "Concurrent directory/file discovery with soft-404 filtering."

    def applies(self, host: Host) -> bool:
        return bool(base_urls(host))

    def _wordlist(self) -> list[str]:
        if self.config.dir_wordlist and Path(self.config.dir_wordlist).exists():
            words = Path(self.config.dir_wordlist).read_text().split()
        else:
            bundled = Path(__file__).resolve().parents[2] / "data" / "wordlists" / "common.txt"
            words = bundled.read_text().split()
        return words[: self.config.max_dir_requests]

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        words = self._wordlist()
        for url, port in base_urls(host):
            out.extend(self._scan(host, url, port, words))
        return out

    def _scan(self, host, url, port, words) -> list[Finding]:
        out: list[Finding] = []
        with client(self.config) as c:
            # Soft-404 baseline.
            rnd = "".join(random.choices(string.ascii_lowercase, k=16))
            baseline_len = -1
            baseline_status = 404
            try:
                b = c.get(f"{url}/{rnd}")
                baseline_len = len(b.content)
                baseline_status = b.status_code
            except httpx.HTTPError:
                pass

            def probe(word):
                path = word if word.startswith("/") else f"/{word}"
                try:
                    r = c.get(url + path)
                except httpx.HTTPError:
                    return None
                # Filter soft-404s: same status+similar length as the random path.
                if (r.status_code == baseline_status
                        and abs(len(r.content) - baseline_len) < 32):
                    return None
                if r.status_code in (200, 201, 301, 302, 401, 403, 500):
                    return (path, r.status_code, len(r.content))
                return None

            found = []
            with concurrent.futures.ThreadPoolExecutor(
                    max_workers=self.config.web_threads) as ex:
                for res in ex.map(probe, words):
                    if res:
                        found.append(res)

            for path, status, length in found:
                sev = Severity.INFO
                cat = "recon"
                if any(s in path.lower() for s in _SENSITIVE):
                    sev = Severity.HIGH if status in (200, 301, 302) else Severity.MEDIUM
                    cat = "owasp-a05"
                elif status in (401, 403):
                    sev = Severity.LOW  # exists but protected — still useful intel
                out.append(Finding(
                    title=f"Discovered path: {path} [HTTP {status}]",
                    severity=sev, category=cat, target=host.address, port=port,
                    service="http",
                    description=f"Reachable resource found by content discovery "
                                f"(status {status}, {length} bytes).",
                    evidence=f"{url}{path} -> {status}",
                    remediation="Remove or protect resources that should not be public.",
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))
            log.info("%s:%s dir-scan found %d paths", host.address, port, len(found))
        return out

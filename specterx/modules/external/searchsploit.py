"""searchsploit — Exploit-DB intel.

For every service SpecterX fingerprinted (product + version), query the local
Exploit-DB copy for public exploits. This answers the question an analyst asks
after every version banner: *"is there a known exploit for this?"* — turning a
bare version string into actionable intel, fully offline.

This is intel only: it reports that an exploit EXISTS and where to read it. It
does not run anything (that stays in the opt-in, scope-guarded exploit phase).
"""
from __future__ import annotations

import json
import re
from typing import Iterable

from ...core.models import Confidence, Finding, Severity
from ...core.registry import register
from ._base import ExternalTool, run_tool

_VER = re.compile(r"\d+(?:\.\d+)+")


def parse_searchsploit(raw: str) -> list[dict]:
    """Parse ``searchsploit -j`` JSON into normalised exploit rows."""
    raw = (raw or "").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except ValueError:
        return []
    rows: list[dict] = []
    for r in data.get("RESULTS_EXPLOIT") or []:
        if not isinstance(r, dict):
            continue
        edb = str(r.get("EDB-ID") or "").strip()
        rows.append({
            "title": (r.get("Title") or "").strip(),
            "edb": edb,
            "path": r.get("Path") or "",
            "type": r.get("Type") or "",
        })
    return rows


@register
class SearchSploit(ExternalTool):
    name = "searchsploit"
    description = "Public exploit intel (searchsploit / Exploit-DB) matched to detected versions"
    binary = "searchsploit"
    install_hint = "apt install exploitdb"
    phase = "vuln"

    def applies(self, host) -> bool:
        if not super().applies(host):
            return False
        # Only worthwhile when we have at least one versioned service.
        return any(s.product and s.version for s in host.services.values())

    def run(self, host) -> Iterable[Finding]:
        findings: list[Finding] = []
        seen_edb: set[str] = set()

        for svc in host.services.values():
            if not (svc.product and svc.version):
                continue
            ver = _VER.search(svc.version)
            if not ver:
                continue
            # product words + dotted version, e.g. "vsftpd 2.3.4"
            product = re.sub(r"[^A-Za-z0-9 .+_-]", " ", svc.product).strip()
            terms = [t for t in product.split() if len(t) > 1][:3]
            if not terms:
                continue
            argv = [self.binary, "-j", *terms, ver.group(0)]
            rc, out, _err = run_tool(argv, timeout=min(self.timeout, 60))

            matches = parse_searchsploit(out)
            if not matches:
                continue
            kept = 0
            for m in matches:
                if not m["title"] or m["edb"] in seen_edb:
                    continue
                seen_edb.add(m["edb"])
                refs = []
                if m["edb"]:
                    refs.append(f"https://www.exploit-db.com/exploits/{m['edb']}")
                hints = []
                if m["edb"]:
                    hints.append(f"searchsploit -m {m['edb']}   # copy exploit locally")
                findings.append(Finding(
                    title=f"Public exploit: {m['title']}",
                    severity=Severity.HIGH,
                    description=(f"Exploit-DB lists a public exploit matching "
                                 f"{svc.product} {svc.version} on port {svc.port}. "
                                 "Validate the version before relying on it — a "
                                 "patched build can still report an old banner."),
                    target=host.address,
                    port=svc.port,
                    service=svc.name,
                    confidence=Confidence.POSSIBLE,   # version-string match only
                    category="exploit-intel",
                    evidence=f"{svc.product} {svc.version} → EDB-{m['edb']} ({m['type']})",
                    references=refs,
                    exploit_hints=hints,
                    module=self.name,
                ))
                kept += 1
                if kept >= 8:        # cap noise per service
                    break
        return findings

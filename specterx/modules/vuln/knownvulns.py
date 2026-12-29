"""Offline known-vulnerability matching.

Reads data/vuln_signatures.json and matches every fingerprinted service's
product+version against the signatures. This is the reliable, network-free CVE
engine — it works in a lab with no internet. Matches are reported at POSSIBLE
confidence by default (version strings can be back-ported/patched) unless the
signature is a build-level backdoor.

A small self-contained version comparator avoids any external dependency.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Iterable

from ...core.logging import get_logger
from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register

log = get_logger("specterx.vuln")

_SIG_PATH = Path(__file__).resolve().parents[2] / "data" / "vuln_signatures.json"


def _parse_version(v: str) -> tuple:
    """Turn '2.4.7p1' -> (2,4,7,1) for comparison. Non-numeric parts -> 0."""
    parts = re.split(r"[.\-_p]", v)
    nums = []
    for p in parts:
        m = re.match(r"\d+", p)
        nums.append(int(m.group()) if m else 0)
    return tuple(nums) or (0,)


def _cmp(a: str, b: str) -> int:
    ta, tb = _parse_version(a), _parse_version(b)
    length = max(len(ta), len(tb))
    ta += (0,) * (length - len(ta))
    tb += (0,) * (length - len(tb))
    return (ta > tb) - (ta < tb)


def _matches_spec(version: str, spec: str) -> bool:
    """spec like '>=3.0.20,<=3.0.25' or '==2.3.4' or '<7.7'."""
    for clause in spec.split(","):
        clause = clause.strip()
        m = re.match(r"(==|>=|<=|>|<)\s*(.+)", clause)
        if not m:
            return False
        op, ref = m.group(1), m.group(2).strip()
        c = _cmp(version, ref)
        ok = {
            "==": c == 0, ">=": c >= 0, "<=": c <= 0,
            ">": c > 0, "<": c < 0,
        }[op]
        if not ok:
            return False
    return True


@lru_cache(maxsize=1)
def _load_signatures() -> list[dict]:
    try:
        return json.loads(_SIG_PATH.read_text()).get("signatures", [])
    except Exception as e:  # pragma: no cover
        log.warning("could not load vuln signatures: %s", e)
        return []


@register
class KnownVulns(Check):
    name = "known-vulns"
    phase = "vuln"
    description = "Offline product/version -> CVE signature matching."

    def applies(self, host: Host) -> bool:
        return any(s.product and s.version for s in host.services.values())

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        sigs = _load_signatures()
        for svc in host.services.values():
            if not (svc.product and svc.version):
                continue
            for sig in sigs:
                if sig["product"].lower() != svc.product.lower():
                    continue
                try:
                    if not _matches_spec(svc.version, sig["versions"]):
                        continue
                except Exception:
                    continue
                sev = Severity.from_cvss(sig.get("cvss", 5.0))
                is_backdoor = "backdoor" in sig["title"].lower()
                out.append(Finding(
                    title=f"{sig['title']} ({sig['cve']})",
                    severity=sev, category="cve", target=host.address,
                    port=svc.port, service=svc.name, cvss=sig.get("cvss"),
                    description=f"{sig['description']} Matched {svc.product} "
                                f"{svc.version} against {sig['versions']}.",
                    evidence=f"{svc.product} {svc.version} on port {svc.port}",
                    remediation="Upgrade to a fixed version.",
                    references=[sig["cve"],
                               f"https://nvd.nist.gov/vuln/detail/{sig['cve']}"],
                    exploit_hints=sig.get("exploit", []),
                    confidence=Confidence.LIKELY if is_backdoor
                    else Confidence.POSSIBLE,
                    module=self.name,
                ))
        if out:
            log.info("%s: %d signature matches", host.address, len(out))
        return out

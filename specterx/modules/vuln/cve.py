"""Optional online CVE enrichment via the NVD API.

When the machine has internet and the user hasn't passed --offline, SpecterX asks
NVD for CVEs affecting each detected product+version and adds any high-severity
ones not already covered by the offline signatures. This is *enrichment*: the tool
is fully functional offline (knownvulns.py), and this module silently does nothing
if NVD is unreachable so a lab run never hangs.
"""
from __future__ import annotations

from typing import Iterable

from ...core.logging import get_logger
from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register

log = get_logger("specterx.cve")

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@register
class NvdLookup(Check):
    name = "nvd-lookup"
    phase = "vuln"
    description = "Enrich findings with live CVE data from NVD (optional, online)."

    def applies(self, host: Host) -> bool:
        if self.config.offline or not self.config.cve_lookup:
            return False
        return any(s.product and s.version for s in host.services.values())

    def run(self, host: Host) -> Iterable[Finding]:
        try:
            import httpx
        except Exception:
            return []
        out: list[Finding] = []
        seen_products: set[str] = set()
        with httpx.Client(timeout=15,
                          headers={"User-Agent": self.config.user_agent}) as c:
            for svc in host.services.values():
                if not (svc.product and svc.version):
                    continue
                key = f"{svc.product}:{svc.version}"
                if key in seen_products:
                    continue
                seen_products.add(key)
                out.extend(self._query(c, host, svc))
        return out

    def _query(self, c, host, svc) -> list[Finding]:
        out: list[Finding] = []
        params = {
            "keywordSearch": f"{svc.product} {svc.version}",
            "resultsPerPage": 8,
        }
        try:
            r = c.get(NVD_URL, params=params)
            if r.status_code != 200:
                return []
            data = r.json()
        except Exception as e:
            log.debug("NVD unreachable (%s) — relying on offline signatures", e)
            return []

        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cid = cve.get("id", "")
            metrics = cve.get("metrics", {})
            score = self._best_score(metrics)
            if score is None or score < 7.0:   # only surface High/Critical online
                continue
            desc = next((d["value"] for d in cve.get("descriptions", [])
                         if d.get("lang") == "en"), "")
            out.append(Finding(
                title=f"{cid} may affect {svc.product} {svc.version}",
                severity=Severity.from_cvss(score), category="cve",
                target=host.address, port=svc.port, service=svc.name, cvss=score,
                description=(desc[:300] + "…") if len(desc) > 300 else desc,
                evidence=f"NVD keyword match: {svc.product} {svc.version}",
                remediation="Verify applicability and patch if affected.",
                references=[cid, f"https://nvd.nist.gov/vuln/detail/{cid}"],
                confidence=Confidence.POSSIBLE, module=self.name,
            ))
        return out[:5]

    @staticmethod
    def _best_score(metrics: dict):
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                try:
                    return metrics[key][0]["cvssData"]["baseScore"]
                except (KeyError, IndexError):
                    continue
        return None

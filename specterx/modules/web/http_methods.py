"""Dangerous HTTP method detection (OPTIONS / PUT / DELETE / TRACE).

TRACE enables Cross-Site Tracing; PUT/DELETE may allow uploading or removing files.
We ask the server via OPTIONS and verify TRACE reflectively.
"""
from __future__ import annotations

from typing import Iterable

import httpx

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register
from ._common import base_urls, client


@register
class HttpMethods(Check):
    name = "http-methods"
    phase = "web"
    description = "Detect risky HTTP methods (PUT, DELETE, TRACE)."

    def applies(self, host: Host) -> bool:
        return bool(base_urls(host))

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        with client(self.config) as c:
            for url, port in base_urls(host):
                out.extend(self._check(host, url, port, c))
        return out

    def _check(self, host, url, port, c: httpx.Client) -> list[Finding]:
        out: list[Finding] = []
        try:
            r = c.request("OPTIONS", url)
        except httpx.HTTPError:
            return out
        allow = r.headers.get("allow", "")
        risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH")
                 if m in allow.upper()]
        if risky:
            sev = Severity.HIGH if ("PUT" in risky or "DELETE" in risky) else Severity.MEDIUM
            out.append(Finding(
                title=f"Risky HTTP methods enabled: {', '.join(risky)}",
                severity=sev, category="owasp-a05", target=host.address, port=port,
                service="http",
                description="Methods like PUT/DELETE can allow file upload/removal; "
                            "TRACE enables Cross-Site Tracing.",
                evidence=f"Allow: {allow}",
                remediation="Disable unused HTTP methods at the server/WAF.",
                confidence=Confidence.CONFIRMED, module=self.name,
            ))

        # Verify TRACE reflectively (XST).
        try:
            t = c.request("TRACE", url, headers={"X-SpecterX-Probe": "xst-test"})
            if t.status_code == 200 and "xst-test" in t.text:
                out.append(Finding(
                    title="HTTP TRACE method reflects request (Cross-Site Tracing)",
                    severity=Severity.MEDIUM, category="owasp-a05",
                    target=host.address, port=port, service="http",
                    description="TRACE echoes request headers, aiding XST attacks to "
                                "steal HttpOnly cookies.",
                    evidence="TRACE reflected custom header",
                    remediation="Disable the TRACE method.",
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))
        except httpx.HTTPError:
            pass
        return out

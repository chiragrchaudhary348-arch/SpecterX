"""HTTP security-header assessment.

For every web service we fetch the root and evaluate the standard defensive
headers (HSTS, CSP, X-Frame-Options, etc.), flag information-leaking Server/
X-Powered-By headers, and check cookie security attributes. Generic — this is the
same battery a scanner runs against any website, not something lab-specific.
"""
from __future__ import annotations

from typing import Iterable

import httpx

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register
from ._common import base_urls, client

# header -> (severity, description, remediation)
_EXPECTED = {
    "strict-transport-security": (
        Severity.MEDIUM, "Missing HSTS header.",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."),
    "content-security-policy": (
        Severity.MEDIUM, "Missing Content-Security-Policy.",
        "Define a CSP to mitigate XSS and data injection."),
    "x-frame-options": (
        Severity.LOW, "Missing X-Frame-Options (clickjacking).",
        "Set 'X-Frame-Options: DENY' or a frame-ancestors CSP."),
    "x-content-type-options": (
        Severity.LOW, "Missing X-Content-Type-Options.",
        "Set 'X-Content-Type-Options: nosniff'."),
    "referrer-policy": (
        Severity.INFO, "Missing Referrer-Policy.",
        "Set a Referrer-Policy such as 'no-referrer-when-downgrade'."),
}


@register
class SecurityHeaders(Check):
    name = "http-headers"
    phase = "web"
    description = "Evaluate HTTP security headers, server banners and cookie flags."

    def applies(self, host: Host) -> bool:
        return bool(base_urls(host))

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        with client(self.config) as c:
            for url, port in base_urls(host):
                try:
                    r = c.get(url)
                except httpx.HTTPError:
                    continue
                out.extend(self._eval(host, url, port, r))
        return out

    def _eval(self, host, url, port, r: httpx.Response) -> list[Finding]:
        out: list[Finding] = []
        headers = {k.lower(): v for k, v in r.headers.items()}
        is_https = url.startswith("https")

        for h, (sev, desc, rem) in _EXPECTED.items():
            if h == "strict-transport-security" and not is_https:
                continue
            if h not in headers:
                out.append(Finding(
                    title=f"{desc} ({url})", severity=sev, category="owasp-a05",
                    target=host.address, port=port, service="http",
                    description=desc + " OWASP A05:2021 – Security Misconfiguration.",
                    remediation=rem, confidence=Confidence.CONFIRMED,
                    module=self.name,
                ))

        # Information disclosure via Server / X-Powered-By.
        for h in ("server", "x-powered-by", "x-aspnet-version"):
            if h in headers and headers[h].strip():
                out.append(Finding(
                    title=f"Technology disclosed via '{h}' header: {headers[h]}",
                    severity=Severity.INFO, category="owasp-a05",
                    target=host.address, port=port, service="http",
                    description="Version banners help attackers target known CVEs.",
                    evidence=f"{h}: {headers[h]}",
                    remediation=f"Suppress or genericise the '{h}' header.",
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))

        # Cookie flags.
        for raw in r.headers.get_list("set-cookie"):
            low = raw.lower()
            name = raw.split("=", 1)[0]
            problems = []
            if "httponly" not in low:
                problems.append("HttpOnly")
            if is_https and "secure" not in low:
                problems.append("Secure")
            if "samesite" not in low:
                problems.append("SameSite")
            if problems:
                out.append(Finding(
                    title=f"Cookie '{name}' missing {', '.join(problems)} attribute(s)",
                    severity=Severity.LOW, category="owasp-a05",
                    target=host.address, port=port, service="http",
                    description="Insecure cookie attributes expose sessions to theft "
                                "or CSRF.",
                    evidence=raw[:120],
                    remediation="Set HttpOnly, Secure (HTTPS) and SameSite on cookies.",
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))
        return out

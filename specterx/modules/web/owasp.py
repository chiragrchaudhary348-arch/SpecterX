"""Lightweight active OWASP checks.

Deliberately a *small* slice of the tool (per the brief). It crawls the landing
page for links-with-parameters and forms, then tests each parameter for:

  * A03 Injection  — error-based SQL injection (a single quote that triggers a
                      recognisable DB error) and reflected XSS (a unique marker
                      reflected un-encoded into the response).
  * A01 Access     — path traversal / LFI on file-looking parameters (aggressive).

Accuracy over noise: XSS is only reported when the exact marker comes back raw,
SQLi only when a known DB error signature appears that was absent in the baseline.
Traversal/command-style payloads are gated behind --aggressive.
"""
from __future__ import annotations

import html
import re
from typing import Iterable
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse

import httpx

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register
from ._common import base_urls, client

_SQL_ERRORS = [
    r"SQL syntax.*MySQL", r"Warning.*mysqli?_", r"MySqlException",
    r"valid MySQL result", r"PostgreSQL.*ERROR", r"pg_query\(\)",
    r"SQLiteException", r"Microsoft OLE DB Provider for SQL Server",
    r"ODBC SQL Server Driver", r"ORA-\d{5}", r"quoted string not properly terminated",
    r"Unclosed quotation mark",
]
_SQL_RX = re.compile("|".join(_SQL_ERRORS), re.I)

_LINK_RX = re.compile(r'href=["\']([^"\']+\?[^"\']+)["\']', re.I)
_FORM_RX = re.compile(r"<form[^>]*>.*?</form>", re.I | re.S)
_ACTION_RX = re.compile(r'action=["\']([^"\']*)["\']', re.I)
_INPUT_RX = re.compile(r'<(?:input|textarea)[^>]*name=["\']([^"\']+)["\']', re.I)

_XSS_MARKER = 'sp3ct3r"><svg/onload=1>'


@register
class OwaspActive(Check):
    name = "owasp-active"
    phase = "web"
    description = "Error-based SQLi, reflected XSS and (aggressive) traversal tests."

    def applies(self, host: Host) -> bool:
        return bool(base_urls(host))

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        with client(self.config) as c:
            for url, port in base_urls(host):
                targets = self._discover_params(url, c)
                for ep_url, params in targets:
                    out.extend(self._test_params(host, port, ep_url, params, c))
        return out

    def _discover_params(self, base, c: httpx.Client):
        """Return list of (url, {param: value}) to fuzz."""
        found: list[tuple[str, dict]] = []
        try:
            r = c.get(base)
        except httpx.HTTPError:
            return found
        body = r.text

        for href in set(_LINK_RX.findall(body)):
            full = urljoin(base + "/", html.unescape(href))
            parsed = urlparse(full)
            qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            if qs:
                clean = urlunparse(parsed._replace(query=""))
                found.append((clean, qs))

        for form in _FORM_RX.findall(body):
            action = _ACTION_RX.search(form)
            inputs = _INPUT_RX.findall(form)
            if not inputs:
                continue
            act_url = urljoin(base + "/", action.group(1)) if action else base
            found.append((act_url, {name: "1" for name in inputs}))
        return found[:25]  # keep the demo snappy

    def _test_params(self, host, port, url, params, c) -> list[Finding]:
        out: list[Finding] = []
        for pname in list(params.keys()):
            # Baseline
            try:
                base_resp = c.get(url, params=params)
            except httpx.HTTPError:
                continue
            base_has_err = bool(_SQL_RX.search(base_resp.text))

            # --- SQL injection (error based) ---
            inj = dict(params)
            inj[pname] = params[pname] + "'"
            try:
                r = c.get(url, params=inj)
                if _SQL_RX.search(r.text) and not base_has_err:
                    m = _SQL_RX.search(r.text)
                    out.append(Finding(
                        title=f"Possible SQL injection in parameter '{pname}'",
                        severity=Severity.CRITICAL, category="owasp-a03",
                        target=host.address, port=port, service="http", cvss=9.8,
                        description="Injecting a single quote produced a database "
                                    "error, indicating unsanitised input reaches an "
                                    "SQL query. OWASP A03:2021 – Injection.",
                        evidence=f"{url}?{urlencode(inj)}  -> error: "
                                 f"{m.group(0)[:80]}",
                        remediation="Use parameterised queries / prepared statements.",
                        exploit_hints=[f"sqlmap -u '{url}?{urlencode(params)}' "
                                       f"-p {pname} --batch"],
                        confidence=Confidence.LIKELY, module=self.name,
                    ))
            except httpx.HTTPError:
                pass

            # --- Reflected XSS ---
            inj = dict(params)
            inj[pname] = _XSS_MARKER
            try:
                r = c.get(url, params=inj)
                if _XSS_MARKER in r.text:  # reflected un-encoded
                    out.append(Finding(
                        title=f"Reflected XSS in parameter '{pname}'",
                        severity=Severity.HIGH, category="owasp-a03",
                        target=host.address, port=port, service="http", cvss=7.2,
                        description="User input is reflected into the response without "
                                    "encoding, allowing script injection. "
                                    "OWASP A03:2021 – Injection (XSS).",
                        evidence=f"Marker reflected raw at {url} (param {pname})",
                        remediation="Context-aware output encoding; set a CSP.",
                        confidence=Confidence.CONFIRMED, module=self.name,
                    ))
            except httpx.HTTPError:
                pass

            # --- Path traversal / LFI (aggressive only) ---
            if self.config.aggressive:
                inj = dict(params)
                inj[pname] = "../../../../etc/passwd"
                try:
                    r = c.get(url, params=inj)
                    if re.search(r"root:.*:0:0:", r.text):
                        out.append(Finding(
                            title=f"Path traversal / LFI in parameter '{pname}'",
                            severity=Severity.CRITICAL, category="owasp-a01",
                            target=host.address, port=port, service="http", cvss=9.1,
                            description="The parameter allows reading arbitrary files "
                                        "(/etc/passwd retrieved). OWASP A01:2021.",
                            evidence="root:x:0:0 present in response",
                            remediation="Validate/whitelist file paths; never pass "
                                        "user input to filesystem APIs.",
                            confidence=Confidence.CONFIRMED, module=self.name,
                        ))
                except httpx.HTTPError:
                    pass
        return out

"""Web technology detection + exposed-admin / known-app fingerprinting.

Detects common frameworks/CMS and, importantly for lab images, the vulnerable web
apps bundled on Metasploitable (DVWA, Mutillidae, phpMyAdmin, Tomcat manager,
phpinfo). Each recognised app that is security-relevant becomes a finding with the
right next step. Still generic enough to flag real-world exposed admin panels.
"""
from __future__ import annotations

import re
from typing import Iterable

import httpx

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register
from ._common import base_urls, client

# path -> (title, severity, description, hints)
_INTERESTING_PATHS = {
    "/phpinfo.php": ("phpinfo() exposed", Severity.MEDIUM,
                     "phpinfo leaks server paths, modules and configuration.",
                     []),
    "/phpMyAdmin/": ("phpMyAdmin exposed", Severity.MEDIUM,
                     "phpMyAdmin DB admin panel is reachable.",
                     ["msf: auxiliary/scanner/http/phpmyadmin_login"]),
    "/phpmyadmin/": ("phpMyAdmin exposed", Severity.MEDIUM,
                     "phpMyAdmin DB admin panel is reachable.", []),
    "/dvwa/": ("DVWA (Damn Vulnerable Web App) detected", Severity.HIGH,
               "DVWA is an intentionally vulnerable training app.", []),
    "/mutillidae/": ("Mutillidae vulnerable app detected", Severity.HIGH,
                     "Mutillidae is an intentionally vulnerable training app.", []),
    "/manager/html": ("Tomcat Manager exposed", Severity.HIGH,
                      "Tomcat Manager allows WAR deploy -> RCE if creds are weak.",
                      ["msf: exploit/multi/http/tomcat_mgr_upload"]),
    "/server-status": ("Apache server-status exposed", Severity.MEDIUM,
                       "mod_status leaks live request/URL data.", []),
    "/.git/HEAD": ("Exposed .git directory", Severity.HIGH,
                   "A reachable .git dir can leak full source and secrets.",
                   ["git-dumper <url>/.git/ out/"]),
    "/.env": ("Exposed .env file", Severity.CRITICAL,
              ".env files commonly contain DB creds and API keys.", []),
    "/robots.txt": ("robots.txt present", Severity.INFO,
                    "May reveal hidden paths.", []),
}

_TECH_SIGNS = [
    (re.compile(r"wp-content|wordpress", re.I), "WordPress"),
    (re.compile(r"Drupal", re.I), "Drupal"),
    (re.compile(r"Joomla", re.I), "Joomla"),
    (re.compile(r"X-Powered-By: PHP", re.I), "PHP"),
    (re.compile(r"laravel_session", re.I), "Laravel"),
    (re.compile(r"csrftoken|django", re.I), "Django"),
    (re.compile(r"Apache Tomcat", re.I), "Apache Tomcat"),
    (re.compile(r"jenkins", re.I), "Jenkins"),
]


@register
class TechDetect(Check):
    name = "tech-detect"
    phase = "web"
    description = "Fingerprint web tech and locate exposed apps/admin panels."

    def applies(self, host: Host) -> bool:
        return bool(base_urls(host))

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        with client(self.config) as c:
            for url, port in base_urls(host):
                out.extend(self._detect(host, url, port, c))
        return out

    def _detect(self, host, url, port, c: httpx.Client) -> list[Finding]:
        out: list[Finding] = []
        try:
            root = c.get(url)
        except httpx.HTTPError:
            return out
        blob = root.text[:4000] + " " + "\n".join(
            f"{k}: {v}" for k, v in root.headers.items())
        techs = sorted({name for rx, name in _TECH_SIGNS if rx.search(blob)})
        if techs:
            out.append(Finding(
                title=f"Web technologies: {', '.join(techs)}",
                severity=Severity.INFO, category="recon", target=host.address,
                port=port, service="http", evidence=", ".join(techs),
                confidence=Confidence.LIKELY, module=self.name,
            ))

        for path, (title, sev, desc, hints) in _INTERESTING_PATHS.items():
            try:
                r = c.get(url + path)
            except httpx.HTTPError:
                continue
            if r.status_code < 400 and r.status_code != 403:
                if path == "/robots.txt" and "Disallow" not in r.text:
                    continue
                out.append(Finding(
                    title=f"{title} ({url}{path})", severity=sev,
                    category="owasp-a05", target=host.address, port=port,
                    service="http", description=desc,
                    evidence=f"HTTP {r.status_code} at {url}{path}",
                    remediation="Remove or restrict access to this resource.",
                    exploit_hints=hints, confidence=Confidence.CONFIRMED,
                    module=self.name,
                ))
        return out

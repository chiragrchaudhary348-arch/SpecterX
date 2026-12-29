"""Reporting: terminal summary + HTML + JSON.

The terminal summary is severity-sorted (Critical -> Info) because that's what the
operator wants to see at the end of a run. The HTML report is a self-contained,
styled artifact suitable for submitting / handing to a client. JSON is for tooling.
"""
from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from rich.box import ROUNDED
from rich.panel import Panel
from rich.table import Table

from ..core.config import Config
from ..core.logging import get_console
from ..core.models import Finding, Host, Severity

_SEV_STYLE = {
    4: "sev.critical", 3: "sev.high", 2: "sev.medium", 1: "sev.low", 0: "sev.info",
}
_TPL_DIR = Path(__file__).resolve().parent / "templates"


class Reporter:
    def __init__(self, config: Config):
        self.config = config
        self.console = get_console()

    # ------------------------------------------------------------------
    def _all_findings(self, hosts: list[Host]) -> list[Finding]:
        findings: list[Finding] = []
        for h in hosts:
            findings.extend(h.findings)
        # Sort: severity desc, then confidence desc.
        findings.sort(key=lambda f: (int(f.severity), int(f.confidence)),
                      reverse=True)
        return findings

    def _stats(self, findings: list[Finding]) -> Counter:
        return Counter(int(f.severity) for f in findings)

    def _risk(self, findings: list[Finding]) -> tuple[int, str]:
        """A 0-100 risk score + label. Exploited findings weigh heaviest."""
        weight = {4: 40, 3: 18, 2: 7, 1: 2, 0: 0}
        score = 0
        for f in findings:
            score += weight[int(f.severity)]
            if f.exploited:
                score += 15
        score = min(100, score)
        label = ("Critical" if score >= 75 else "High" if score >= 45
                 else "Medium" if score >= 20 else "Low" if score > 0 else "Minimal")
        return score, label

    def _exploited(self, findings: list[Finding]) -> list[Finding]:
        return [f for f in findings if f.exploited]

    # ------------------------------------------------------------------
    def terminal_summary(self, hosts: list[Host],
                         diff: dict | None = None) -> None:
        findings = self._all_findings(hosts)
        stats = self._stats(findings)
        score, label = self._risk(findings)
        exploited = self._exploited(findings)
        c = self.console

        c.print()
        c.rule("[bold]SCAN COMPLETE — RESULTS[/bold]")

        # Risk banner.
        bar = (f"[sev.critical]Critical {stats[4]}[/]   "
               f"[sev.high]High {stats[3]}[/]   "
               f"[sev.medium]Medium {stats[2]}[/]   "
               f"[sev.low]Low {stats[1]}[/]   "
               f"[sev.info]Info {stats[0]}[/]")
        hosts_up = sum(1 for h in hosts if h.is_up)
        ports = sum(len(h.open_ports) for h in hosts)
        risk_style = ("sev.critical" if label in ("Critical", "High")
                      else "sev.medium" if label == "Medium" else "good")
        c.print(Panel(
            f"[bold]Risk score: [{risk_style}]{score}/100 ({label})[/{risk_style}][/bold]\n\n"
            f"{bar}\n\n[muted]{hosts_up}/{len(hosts)} host(s) up · "
            f"{ports} open ports · {len(findings)} findings · "
            f"{len(exploited)} exploited[/muted]",
            title="Risk summary", box=ROUNDED, border_style="cyan"))

        # Exploitation callout — the headline for an --exploit run.
        if exploited:
            t = Table(title="⚡ EXPLOITED — proven access",
                      box=ROUNDED, title_style="bold red", show_lines=True)
            t.add_column("Host:Port", no_wrap=True)
            t.add_column("What")
            t.add_column("Proof", overflow="fold")
            for f in exploited:
                loc = f"{f.target}:{f.port}" if f.port else f.target
                proof = (f.proof or f.evidence or "")[:160]
                t.add_row(loc, f.title.replace("EXPLOITED: ", ""), proof)
            c.print(t)

        # The key table: actionable findings (Medium and above), severity-first.
        actionable = [f for f in findings if f.severity >= Severity.MEDIUM]
        if actionable:
            t = Table(title="Medium / High / Critical findings",
                      box=ROUNDED, show_lines=False, title_style="bold")
            t.add_column("Severity", no_wrap=True)
            t.add_column("Host:Port", no_wrap=True)
            t.add_column("Finding")
            t.add_column("Conf.", no_wrap=True)
            for f in actionable:
                style = _SEV_STYLE[int(f.severity)]
                loc = f"{f.target}:{f.port}" if f.port else f.target
                t.add_row(
                    f"[{style}]{f.severity.label}[/{style}]",
                    loc, f.title, f.confidence.label)
            c.print(t)
        else:
            c.print("[good]No Medium+ severity findings.[/good]")

        if diff and (diff.get("new") or diff.get("fixed")):
            c.print(f"[muted]Since last run: "
                    f"[good]{len(diff.get('fixed', []))} fixed[/good], "
                    f"[warn]{len(diff.get('new', []))} new[/warn][/muted]")

        out = self.config.out_path
        c.print(f"\n[good]Reports written to[/good] "
                f"[bold]{out}/report.html[/bold], {out}/report.json")

    # ------------------------------------------------------------------
    def write_json(self, hosts: list[Host], diff: dict | None = None) -> Path:
        findings = self._all_findings(hosts)
        stats = self._stats(findings)
        score, label = self._risk(findings)
        data = {
            "tool": "SpecterX",
            "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
            "summary": {
                "hosts": len(hosts),
                "hosts_up": sum(1 for h in hosts if h.is_up),
                "open_ports": sum(len(h.open_ports) for h in hosts),
                "findings": len(findings),
                "exploited": len(self._exploited(findings)),
                "risk_score": score,
                "risk_label": label,
                "severity": {Severity(s).label: stats[s] for s in range(5)},
            },
            "diff": diff or {},
            "hosts": [h.to_dict() for h in hosts],
        }
        path = self.config.out_path / "report.json"
        path.write_text(json.dumps(data, indent=2, default=str))
        return path

    # ------------------------------------------------------------------
    def write_html(self, hosts: list[Host], diff: dict | None = None) -> Path:
        findings = self._all_findings(hosts)
        stats = self._stats(findings)
        env = Environment(
            loader=FileSystemLoader(str(_TPL_DIR)),
            autoescape=select_autoescape(["html"]),
        )
        env.filters["sevlabel"] = lambda s: Severity(int(s)).label.lower()
        score, label = self._risk(findings)
        tpl = env.get_template("report.html.j2")
        html = tpl.render(
            generated=time.strftime("%Y-%m-%d %H:%M:%S"),
            hosts=hosts,
            findings=findings,
            exploited=self._exploited(findings),
            stats={Severity(s).label: stats[s] for s in range(5)},
            total=len(findings),
            risk_score=score,
            risk_label=label,
            scope=", ".join(self.config.targets),
            diff=diff or {},
        )
        path = self.config.out_path / "report.html"
        path.write_text(html)
        return path

    def generate(self, hosts: list[Host], diff: dict | None = None) -> None:
        self.write_json(hosts, diff)
        self.write_html(hosts, diff)
        self.terminal_summary(hosts, diff)

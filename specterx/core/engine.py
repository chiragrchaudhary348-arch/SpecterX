"""The orchestration / decision engine.

This is the 'auto' in auto-pentest. It walks the phases in order and, for each
host, asks every registered check whether it `applies()`. Because earlier phases
enrich the Host (open ports, detected products, banners), later checks make
*decisions* based on real findings:

    scan finds 445 open  ->  SMB enum check now applies
    banner says 'vsftpd 2.3.4'  ->  known-vuln + CVE checks light up
    port 80 open  ->  the whole web battery fires

No check is hard-wired to a target; the graph of what-runs-next emerges from
what was discovered. Sync checks run in a thread pool; async checks are awaited.
"""
from __future__ import annotations

import asyncio
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from rich.progress import (BarColumn, Progress, SpinnerColumn, TextColumn,
                           TimeElapsedColumn)

from .config import Config
from .logging import get_console, get_logger
from .models import Finding, Host
from .registry import (PHASES, AsyncCheck, Check, all_checks, load_all_modules)
from .scope import Scope, ScopeError
from .store import Store

log = get_logger("specterx.engine")


class Engine:
    def __init__(self, config: Config, scope: Scope, store: Store | None = None):
        self.config = config
        self.scope = scope
        self.store = store
        self.console = get_console()
        self._pool = ThreadPoolExecutor(max_workers=max(8, config.web_threads))
        load_all_modules()
        # Instantiate the checks the user enabled, grouped by phase.
        self._checks: dict[str, list[Check]] = {p: [] for p in PHASES}
        for cls in all_checks():
            if cls.phase in config.phases or cls.phase == "scan":
                self._checks[cls.phase].append(cls(config))

    # ------------------------------------------------------------------
    async def run(self) -> list[Host]:
        hosts: list[Host] = []
        if self.store:
            self.store.start_run(self.config.targets,
                                 {"scope": self.scope.describe()})
        for target in self.config.targets:
            try:
                self.scope.authorise(target)
            except ScopeError as e:
                self.console.print(f"[bad]SCOPE DENIED[/bad] {e}")
                log.error("scope denied: %s", e)
                continue
            host = Host(address=target)
            await self._run_host(host)
            hosts.append(host)
            if self.store:
                self.store.save_host(host)
        if self.store:
            self.store.finish_run()
        return hosts

    # ------------------------------------------------------------------
    async def _run_host(self, host: Host) -> None:
        self.console.rule(f"[bold cyan]Target: {host.address}[/bold cyan]")
        start = time.time()
        seen: set[str] = set()

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=30),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=self.console,
            transient=True,
        ) as progress:
            for phase in self.config.phases:
                checks = [c for c in self._checks.get(phase, [])]
                if not checks:
                    continue
                # Re-evaluate applies() every phase: decisions depend on what
                # earlier phases discovered.
                active = [c for c in checks if _safe_applies(c, host)]
                if not active:
                    continue
                task = progress.add_task(
                    f"[info]{phase}[/info]", total=len(active))
                for check in active:
                    progress.update(task, description=f"[info]{phase}[/info] · {check.name}")
                    findings = await self._run_check(check, host)
                    for f in findings:
                        f.module = f.module or check.name
                        if f.fingerprint in seen:
                            continue
                        seen.add(f.fingerprint)
                        host.add_finding(f)
                        self._announce(f)
                    progress.advance(task)
                progress.remove_task(task)

        host.meta["duration"] = round(time.time() - start, 1)
        self._phase_summary(host)

    # ------------------------------------------------------------------
    async def _run_check(self, check: Check, host: Host) -> list[Finding]:
        try:
            if isinstance(check, AsyncCheck):
                result = await check.run_async(host)
            else:
                loop = asyncio.get_running_loop()
                result = await loop.run_in_executor(self._pool, check.run, host)
            return list(result or [])
        except Exception as e:  # a single bad check must never abort the run
            log.warning("check '%s' failed: %s", check.name, e)
            if self.config.verbose:
                self.console.print_exception()
            return []

    # ------------------------------------------------------------------
    def _announce(self, f: Finding) -> None:
        style = {
            4: "sev.critical", 3: "sev.high", 2: "sev.medium",
            1: "sev.low", 0: "sev.info",
        }[int(f.severity)]
        loc = f":{f.port}" if f.port else ""
        self.console.print(
            f"  [{style}]{f.severity.label:<8}[/{style}] "
            f"[muted]{f.target}{loc}[/muted] {f.title}")

    def _phase_summary(self, host: Host) -> None:
        counts = {s: 0 for s in range(5)}
        for f in host.findings:
            counts[int(f.severity)] += 1
        self.console.print(
            f"  [muted]{len(host.open_ports)} open ports · "
            f"{len(host.findings)} findings "
            f"(C:{counts[4]} H:{counts[3]} M:{counts[2]} L:{counts[1]} I:{counts[0]}) "
            f"· {host.meta.get('duration', 0)}s[/muted]\n")


def _safe_applies(check: Check, host: Host) -> bool:
    try:
        return check.applies(host)
    except Exception:
        return False

"""SpecterX command-line interface.

Usage examples:
    specterx scan 192.168.56.101
    specterx scan http://testsite.local --aggressive
    specterx scan 192.168.56.0/24 --top 200 -o acme-report
    specterx scan target.com --scope-file scope.txt --offline

Accepts IPs, hostnames, URLs and CIDR ranges. Everything funnels through the scope
guard before a single packet is sent.
"""
from __future__ import annotations

import asyncio
import ipaddress
import sys
from typing import Optional
from urllib.parse import urlparse

import typer
from rich.panel import Panel

from .core.config import Config, TOP_PORTS
from .core.engine import Engine
from .core.logging import get_console, setup_logging
from .core.scope import Scope, ScopeError
from .core.store import Store
from .report.reporter import Reporter

app = typer.Typer(add_completion=False, invoke_without_command=True,
                  help="SpecterX — advanced terminal auto-pentest framework.")
console = get_console()


@app.callback()
def _root(ctx: typer.Context):
    """Launch the interactive wizard when no subcommand is given."""
    if ctx.invoked_subcommand is None:
        wizard()

BANNER = r"""[bold cyan]
███████╗██████╗ ███████╗ ██████╗████████╗███████╗██████╗ ██╗  ██╗
██╔════╝██╔══██╗██╔════╝██╔════╝╚══██╔══╝██╔════╝██╔══██╗╚██╗██╔╝
███████╗██████╔╝█████╗  ██║        ██║   █████╗  ██████╔╝ ╚███╔╝
╚════██║██╔═══╝ ██╔══╝  ██║        ██║   ██╔══╝  ██╔══██╗ ██╔██╗
███████║██║     ███████╗╚██████╗   ██║   ███████╗██║  ██║██╔╝ ██╗
╚══════╝╚═╝     ╚══════╝ ╚═════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝[/bold cyan]
       [muted]advanced automated penetration-testing framework · v2.0[/muted]
"""


def _expand_target(raw: str) -> tuple[list[str], set[int]]:
    """Normalise one CLI target into (hosts, extra_ports).

    * URL  -> host (+ its port as an extra port to scan)
    * CIDR -> every host address in the range
    * else -> the bare host
    """
    extra: set[int] = set()
    raw = raw.strip()
    if "://" in raw:
        u = urlparse(raw)
        host = u.hostname or raw
        if u.port:
            extra.add(u.port)
        elif u.scheme == "https":
            extra.add(443)
        else:
            extra.add(80)
        return [host], extra
    try:
        net = ipaddress.ip_network(raw, strict=False)
        if net.num_addresses > 1:
            hosts = [str(h) for h in net.hosts()]
            # Guard against a careless /8.
            if len(hosts) > 1024:
                console.print(f"[warn]{raw} expands to {len(hosts)} hosts; "
                              f"scanning the first 1024.[/warn]")
                hosts = hosts[:1024]
            return hosts, extra
    except ValueError:
        pass
    return [raw], extra


@app.command()
def scan(
    targets: list[str] = typer.Argument(..., help="IP / hostname / URL / CIDR."),
    scope: list[str] = typer.Option([], "--scope", "-s",
                                    help="Additional in-scope host/CIDR (repeatable)."),
    scope_file: Optional[str] = typer.Option(None, "--scope-file",
                                             help="File of in-scope entries."),
    allow_public: bool = typer.Option(False, "--allow-public",
        help="Permit scanning public IPs (requires written authorisation)."),
    ports: Optional[str] = typer.Option(None, "--ports", "-p",
        help="Comma list/ranges e.g. 22,80,8000-8100. Default: curated top ports."),
    full: bool = typer.Option(False, "--full", help="Scan all 65535 TCP ports."),
    no_nmap: bool = typer.Option(False, "--no-nmap", help="Disable nmap integration."),
    offline: bool = typer.Option(False, "--offline",
                                help="Never touch the internet (no NVD lookups)."),
    aggressive: bool = typer.Option(False, "--aggressive", "-a",
        help="Enable intrusive checks (LFI/traversal payloads etc.)."),
    all_in: bool = typer.Option(False, "--all",
        help="EVERYTHING in one shot: all phases + all tools + aggressive + "
             "exploit + full ports. Maximum coverage (and the slowest)."),
    exploit: bool = typer.Option(False, "--exploit", "-x",
        help="Enable the EXPLOIT phase: safe PoC exploits + default-cred tests."),
    exploit_aggressive: bool = typer.Option(False, "--exploit-aggressive",
        help="Allow exploits that may crash the target service."),
    no_creds: bool = typer.Option(False, "--no-creds",
        help="Skip default-credential testing in the exploit phase."),
    auto_msf: bool = typer.Option(False, "--auto-msf",
        help="Actually run the generated Metasploit script (needs msfconsole)."),
    no_msf: bool = typer.Option(False, "--no-msf",
        help="Do not generate Metasploit resource scripts."),
    no_tools: bool = typer.Option(False, "--no-tools",
        help="Disable external tool integration (nuclei, nikto, nmap NSE, wpscan, sqlmap...)."),
    tool_timeout: int = typer.Option(300, "--tool-timeout",
        help="Per-tool wall-clock budget in seconds."),
    wpscan_token: Optional[str] = typer.Option(None, "--wpscan-token",
        help="wpscan API token (unlocks the full WordPress vuln database)."),
    yes: bool = typer.Option(False, "--yes", "-y",
        help="Skip the exploitation confirmation prompt (for automation)."),
    concurrency: int = typer.Option(500, "--concurrency", "-c",
                                   help="Max concurrent socket connects."),
    timeout: float = typer.Option(2.0, "--timeout", help="Connect timeout (s)."),
    phases: Optional[str] = typer.Option(None, "--phases",
        help="Comma list of phases to run (recon,scan,fingerprint,enum,web,vuln)."),
    output: str = typer.Option("specterx-report", "--output", "-o",
                              help="Report output directory."),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    quiet: bool = typer.Option(False, "--quiet", "-q"),
):
    """Run a full automated assessment against one or more targets."""
    if not quiet:
        console.print(BANNER)

    # --all: the one-shot "do everything" switch. Turns on aggressive web tests,
    # the exploit phase and every external tool; scans all 65535 ports unless the
    # user pinned a specific --ports list.
    if all_in:
        aggressive = True
        exploit = True
        if not ports:
            full = True
        console.print("[warn]--all: maximum-coverage mode "
                      "(all phases · all tools · aggressive · exploit"
                      f"{' · full ports' if not ports else ''}).[/warn]")

    # Expand targets.
    hosts: list[str] = []
    extra_ports: set[int] = set()
    for t in targets:
        hs, ep = _expand_target(t)
        hosts.extend(hs)
        extra_ports |= ep

    # Build config.
    cfg = Config(
        targets=hosts,
        allow_public=allow_public,
        full_ports=full,
        use_nmap=not no_nmap,
        offline=offline,
        aggressive=aggressive or exploit_aggressive,
        exploit=exploit or exploit_aggressive,
        exploit_aggressive=exploit_aggressive,
        test_credentials=not no_creds,
        use_msf=not no_msf,
        auto_msf=auto_msf,
        use_tools=not no_tools,
        tool_timeout=tool_timeout,
        wpscan_api_token=wpscan_token or "",
        concurrency=concurrency,
        connect_timeout=timeout,
        output_dir=output,
        verbose=verbose,
        quiet=quiet,
    )
    if ports:
        cfg.ports = _parse_ports(ports)
    else:
        cfg.ports = sorted(set(TOP_PORTS) | extra_ports)
    if phases:
        cfg.phases = [p.strip() for p in phases.split(",") if p.strip()]
    if cfg.exploit and "exploit" not in cfg.phases:
        cfg.phases.append("exploit")

    log = setup_logging(verbose, quiet, logfile=f"{output}/specterx.log")

    # Build scope.
    sc = Scope.from_file(scope_file, allow_public) if scope_file else Scope(
        allow_public=allow_public)
    for entry in scope:
        sc.add(entry)
    # NOTE: targets are deliberately NOT auto-added to the scope. The guard logic
    # (scope.authorise) allows private/RFC1918 targets when no scope is declared,
    # but a *public* target still requires it to be listed in --scope/--scope-file
    # or an explicit --allow-public. This stops an accidental scan of a real site.

    _execute(cfg, sc, yes)


def _execute(cfg: Config, sc: Scope, yes: bool) -> None:
    """Shared engagement runner used by both `scan` and the interactive wizard."""
    hosts = cfg.targets
    mode = "AGGRESSIVE" if cfg.aggressive else "standard"
    if cfg.exploit:
        mode += " · EXPLOIT"
    console.print(Panel(
        f"[bold]Targets:[/bold] {len(hosts)} host(s)\n"
        f"[bold]Ports:[/bold] {'ALL (1-65535)' if cfg.full_ports else str(len(cfg.ports)) + ' ports'}\n"
        f"[bold]Phases:[/bold] {', '.join(cfg.phases)}\n"
        f"[bold]Mode:[/bold] {mode}"
        f"{' · offline' if cfg.offline else ''}\n"
        f"[bold]Scope:[/bold] {sc.describe()}",
        title="Engagement", border_style="cyan"))

    # Pre-flight scope check so the user sees denials up front.
    denied = []
    for h in hosts:
        try:
            sc.authorise(h)
        except ScopeError as e:
            denied.append(str(e))
    if denied and len(denied) == len(hosts):
        console.print("[bad]All targets are out of scope:[/bad]")
        for d in denied:
            console.print(f"  [bad]•[/bad] {d}")
        raise typer.Exit(2)

    # Exploitation is intrusive — confirm intent unless -y / quiet.
    if cfg.exploit and not yes and not cfg.quiet:
        console.print(Panel(
            "[bad]EXPLOIT MODE[/bad] will actively attempt to exploit findings "
            "(proof-of-concept command execution, default-credential logins"
            f"{', service-crashing exploits' if cfg.exploit_aggressive else ''}).\n"
            "Only continue against systems you [bold]own or are explicitly "
            "authorised[/bold] to test.",
            title="⚠  Confirm", border_style="red"))
        if not typer.confirm("Proceed with exploitation?", default=False):
            console.print("[warn]Exploit phase cancelled — running assessment only.[/warn]")
            cfg.exploit = False
            cfg.phases = [p for p in cfg.phases if p != "exploit"]

    store = Store(f"{cfg.output_dir}/specterx.db")
    engine = Engine(cfg, sc, store)
    try:
        results = asyncio.run(engine.run())
    except KeyboardInterrupt:
        console.print("\n[warn]Interrupted — writing partial report…[/warn]")
        results = []

    diff = store.diff_against_previous()
    Reporter(cfg).generate(results, diff)
    store.close()


@app.command()
def wizard():
    """Interactive guided mode — answers a few questions, then runs the scan.

    Friendly entry point for users who don't want to remember flags. This is also
    what runs when you launch `specterx` with no arguments.
    """
    console.print(BANNER)
    console.print("[info]Interactive mode — press Enter to accept the default shown in brackets.[/info]\n")

    target = typer.prompt("Target (IP / hostname / URL / CIDR)")
    everything = typer.confirm(
        "Run EVERYTHING? (all phases + all tools + aggressive + exploit)",
        default=True)
    if everything:
        full = typer.confirm("  …also scan ALL 65535 ports? (slower)", default=False)
        aggressive = True
        do_exploit = True
    else:
        full = typer.confirm("Scan ALL 65535 ports? (slower)", default=False)
        aggressive = typer.confirm("Aggressive web checks (LFI/traversal)?", default=False)
        do_exploit = typer.confirm("Enable EXPLOIT mode (safe PoC + default creds)?",
                                   default=False)
    allow_public = False
    output = typer.prompt("Report output folder", default="specterx-report")

    hosts: list[str] = []
    extra_ports: set[int] = set()
    hs, ep = _expand_target(target)
    hosts.extend(hs)
    extra_ports |= ep

    # If the target is public, ask for authorisation confirmation explicitly.
    probe_scope = Scope()
    try:
        probe_scope.authorise(hosts[0])
    except ScopeError:
        console.print("[warn]This looks like a public target.[/warn]")
        allow_public = typer.confirm(
            "Do you have WRITTEN authorisation to test it?", default=False)
        if not allow_public:
            console.print("[bad]Aborting — scan only what you're authorised to test.[/bad]")
            raise typer.Exit(2)

    cfg = Config(
        targets=hosts, allow_public=allow_public, full_ports=full,
        aggressive=aggressive or do_exploit, exploit=do_exploit,
        output_dir=output,
    )
    cfg.ports = sorted(set(TOP_PORTS) | extra_ports)
    if cfg.exploit and "exploit" not in cfg.phases:
        cfg.phases.append("exploit")
    setup_logging(False, False, logfile=f"{output}/specterx.log")

    sc = Scope(allow_public=allow_public)
    _execute(cfg, sc, yes=False)


@app.command("list-checks")
def list_checks():
    """List every registered check (plugin), grouped by phase."""
    from .core.registry import all_checks, load_all_modules
    load_all_modules()
    console.print(BANNER)
    from rich.table import Table
    checks = sorted(all_checks(), key=lambda c: (c.phase, c.name))
    t = Table(title="Registered checks", show_lines=False)
    t.add_column("Phase"); t.add_column("Name"); t.add_column("Description")
    for c in checks:
        t.add_row(c.phase, c.name, c.description)
    console.print(t)
    console.print(f"[muted]{len(checks)} checks loaded.[/muted]")


@app.command()
def tools():
    """Show which external security tools SpecterX can find on this system.

    SpecterX auto-uses whatever is installed; anything missing is simply skipped.
    Install the ones marked ✗ to widen coverage.
    """
    from rich.table import Table

    from .core.registry import all_checks, load_all_modules
    from .modules.external._base import ExternalTool, have
    load_all_modules()
    console.print(BANNER)

    cfg = Config()
    rows = []
    for cls in all_checks():
        if not (isinstance(cls, type) and issubclass(cls, ExternalTool)):
            continue
        inst = cls(cfg)
        ok = inst.available()
        rows.append((ok, cls.name, cls.description, getattr(cls, "install_hint", "")))
    rows.sort(key=lambda r: (not r[0], r[1]))

    t = Table(title="External tool integrations", show_lines=False)
    t.add_column("", justify="center")
    t.add_column("Tool")
    t.add_column("What it adds")
    t.add_column("Install (if missing)")
    for ok, name, desc, hint in rows:
        mark = "[sev.info]✓[/sev.info]" if ok else "[sev.high]✗[/sev.high]"
        t.add_row(mark, name, desc, "" if ok else f"[muted]{hint}[/muted]")
    console.print(t)
    found = sum(1 for r in rows if r[0])
    console.print(f"[muted]{found}/{len(rows)} external tools detected. "
                  f"Missing ones are skipped automatically.[/muted]")


def _parse_ports(spec: str) -> list[int]:
    out: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            out.update(range(int(a), int(b) + 1))
        elif part:
            out.add(int(part))
    return sorted(p for p in out if 0 < p < 65536)


def main():  # entry point
    app()


if __name__ == "__main__":
    main()

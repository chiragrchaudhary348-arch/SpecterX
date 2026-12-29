"""Plugin architecture.

Every capability in SpecterX is a `Check`. A Check declares which phase it belongs
to and whether it `applies()` to a given host (e.g. a web check only applies when
port 80/443 is open). The engine walks the registry, asks each check if it wants
to run, and collects whatever `Finding`s it returns.

Adding a new capability = write a class, decorate it with @register. No wiring.
"""
from __future__ import annotations

import abc
from typing import Iterable, Type

from .config import Config
from .models import Finding, Host


# Canonical phase ordering. The engine runs checks in this order; later phases
# can rely on data produced by earlier ones (the "decision engine" effect).
PHASES = ["recon", "scan", "fingerprint", "enum", "web", "vuln", "exploit", "report"]


class Check(abc.ABC):
    """Base class for every SpecterX capability."""

    name: str = "unnamed"
    phase: str = "enum"
    description: str = ""
    # If set, the check only runs when one of these ports is open. Empty = always.
    requires_ports: tuple[int, ...] = ()
    # Set True for checks that send more intrusive traffic; gated behind --aggressive.
    aggressive: bool = False

    def __init__(self, config: Config):
        self.config = config

    def applies(self, host: Host) -> bool:
        """Default gating: port requirement + aggressive flag. Override for
        richer logic (e.g. 'only if banner mentions Apache')."""
        if self.aggressive and not self.config.aggressive:
            return False
        if self.requires_ports and not host.has_port(*self.requires_ports):
            return False
        return True

    @abc.abstractmethod
    def run(self, host: Host) -> Iterable[Finding]:
        """Perform the check. May mutate host (add services) and yield findings."""
        raise NotImplementedError


class AsyncCheck(Check):
    """A check whose work is async (network heavy). The engine awaits run_async."""

    @abc.abstractmethod
    async def run_async(self, host: Host) -> Iterable[Finding]:  # noqa: D401
        raise NotImplementedError

    def run(self, host: Host) -> Iterable[Finding]:  # pragma: no cover
        raise RuntimeError("AsyncCheck must be driven via run_async")


_REGISTRY: list[Type[Check]] = []


def register(cls: Type[Check]) -> Type[Check]:
    """Class decorator that adds a Check to the global registry."""
    if not getattr(cls, "name", None) or cls.name == "unnamed":
        raise ValueError(f"{cls.__name__} must define a unique .name")
    _REGISTRY.append(cls)
    return cls


def all_checks() -> list[Type[Check]]:
    return list(_REGISTRY)


def checks_for_phase(phase: str) -> list[Type[Check]]:
    return [c for c in _REGISTRY if c.phase == phase]


def load_all_modules() -> None:
    """Import every module package so their @register decorators fire.

    Called once at startup. Kept explicit (rather than pkgutil magic) so the
    import order is predictable and failures are obvious.
    """
    import importlib

    mods = [
        "specterx.modules.recon.dns_enum",
        "specterx.modules.recon.reverse",
        "specterx.modules.scan.portscan",
        "specterx.modules.scan.nmap_scan",
        "specterx.modules.scan.banner",
        "specterx.modules.services.ftp",
        "specterx.modules.services.ssh",
        "specterx.modules.services.telnet",
        "specterx.modules.services.smtp",
        "specterx.modules.services.smb",
        "specterx.modules.services.sql",
        "specterx.modules.services.rservices",
        "specterx.modules.services.misc_rce",
        "specterx.modules.services.snmp",
        "specterx.modules.web.headers",
        "specterx.modules.web.tls",
        "specterx.modules.web.techdetect",
        "specterx.modules.web.dirscan",
        "specterx.modules.web.owasp",
        "specterx.modules.web.http_methods",
        "specterx.modules.web.shellshock",
        "specterx.modules.web.heartbleed",
        "specterx.modules.vuln.cve",
        "specterx.modules.vuln.knownvulns",
        "specterx.modules.exploit.credentials",
        "specterx.modules.exploit.safe_exploits",
        "specterx.modules.exploit.metasploit",
        # External tool integrations (run only when the binary is installed).
        "specterx.modules.external.nuclei",
        "specterx.modules.external.nikto",
        "specterx.modules.external.nmap_vuln",
        "specterx.modules.external.web_recon",
        "specterx.modules.external.wpscan",
        "specterx.modules.external.sqlmap",
        "specterx.modules.external.smb_enum",
        "specterx.modules.external.searchsploit",
        "specterx.modules.external.testssl",
        "specterx.modules.external.subfinder",
        "specterx.modules.external.ffuf",
    ]
    for m in mods:
        importlib.import_module(m)

"""Scope / authorisation guard.

An automated scanner that hits anything you point it at is a liability. SpecterX
refuses to touch a target unless it is inside the declared scope. Scope can be:

  * explicit IPs / hostnames
  * CIDR ranges (e.g. 192.168.56.0/24)
  * a scope file (one entry per line, '#' comments)

By default SpecterX also *blocks* obvious off-limits ranges (public internet) unless
the user explicitly opts in with --allow-public, so an accidental typo during a
college demo can't fire a scan at a real website.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from pathlib import Path


# RFC1918 + loopback + link-local: the "lab" ranges we allow by default.
_PRIVATE_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
    )
]


class ScopeError(Exception):
    """Raised when a target is outside the authorised scope."""


@dataclass
class Scope:
    hosts: set[str] = field(default_factory=set)
    networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    allow_public: bool = False
    _resolved: dict[str, str] = field(default_factory=dict)

    # ---- construction -------------------------------------------------
    @classmethod
    def from_entries(cls, entries: list[str], allow_public: bool = False) -> "Scope":
        sc = cls(allow_public=allow_public)
        for e in entries:
            sc.add(e)
        return sc

    @classmethod
    def from_file(cls, path: str | Path, allow_public: bool = False) -> "Scope":
        sc = cls(allow_public=allow_public)
        for line in Path(path).read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                sc.add(line)
        return sc

    def add(self, entry: str) -> None:
        entry = entry.strip()
        if not entry:
            return
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if net.num_addresses > 1:
                self.networks.append(net)
                return
            entry = str(net.network_address)
        except ValueError:
            pass
        self.hosts.add(entry.lower())

    # ---- checks -------------------------------------------------------
    def _resolve(self, host: str) -> str:
        if host in self._resolved:
            return self._resolved[host]
        try:
            ip = socket.gethostbyname(host)
        except OSError:
            ip = host
        self._resolved[host] = ip
        return ip

    def _is_private(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in _PRIVATE_NETS)

    def is_in_scope(self, target: str) -> bool:
        t = target.strip().lower()
        if t in self.hosts:
            return True
        ip = self._resolve(target)
        if ip in self.hosts:
            return True
        try:
            addr = ipaddress.ip_address(ip)
            if any(addr in n for n in self.networks):
                return True
        except ValueError:
            pass
        return False

    def authorise(self, target: str) -> None:
        """Raise ScopeError unless the target is permitted. The single choke
        point every module must pass through before sending a packet."""
        if self.is_in_scope(target):
            return
        ip = self._resolve(target)
        if not self.hosts and not self.networks:
            # No explicit scope declared: only private ranges unless opted in.
            if self._is_private(ip) or self.allow_public:
                return
            raise ScopeError(
                f"'{target}' ({ip}) is a public address and no scope was declared. "
                f"Add it to --scope / scope file, or pass --allow-public if you have "
                f"written authorisation to test it."
            )
        raise ScopeError(
            f"'{target}' ({ip}) is not in the authorised scope. "
            f"Refusing to scan. Add it to your scope to proceed."
        )

    def describe(self) -> str:
        parts = []
        if self.hosts:
            parts.append(f"hosts={sorted(self.hosts)}")
        if self.networks:
            parts.append(f"nets={[str(n) for n in self.networks]}")
        if not parts:
            parts.append("private-ranges-only" if not self.allow_public else "ANY (public allowed)")
        return ", ".join(parts)

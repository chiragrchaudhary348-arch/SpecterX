"""Core data models for the SpecterX framework.

Everything the engine produces flows through these dataclasses: discovered
hosts, open ports/services, and Findings. Keeping them plain + serialisable
makes the SQLite store and the HTML/JSON reporters trivial.
"""
from __future__ import annotations

import enum
import hashlib
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Optional


class Severity(enum.IntEnum):
    """Ordered so we can sort findings by risk trivially."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()

    @property
    def cvss_band(self) -> str:
        return {
            Severity.INFO: "0.0",
            Severity.LOW: "0.1-3.9",
            Severity.MEDIUM: "4.0-6.9",
            Severity.HIGH: "7.0-8.9",
            Severity.CRITICAL: "9.0-10.0",
        }[self]

    @classmethod
    def from_cvss(cls, score: float) -> "Severity":
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO


class Confidence(enum.IntEnum):
    """How sure are we? Version-based matches are only 'possible'."""

    POSSIBLE = 1   # inferred from a banner/version only
    LIKELY = 2     # multiple weak signals agree
    CONFIRMED = 3  # we actively observed the condition

    @property
    def label(self) -> str:
        return self.name.capitalize()


@dataclass
class Service:
    """A single open port and whatever we learned about it."""

    port: int
    proto: str = "tcp"
    state: str = "open"
    name: str = ""           # e.g. http, ssh, ftp
    product: str = ""        # e.g. Apache httpd, vsftpd
    version: str = ""        # e.g. 2.4.7
    banner: str = ""
    cpe: str = ""            # e.g. cpe:/a:vsftpd:vsftpd:2.3.4
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.port}/{self.proto}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """A single security observation. The unit the report is built from."""

    title: str
    severity: Severity
    description: str = ""
    target: str = ""
    port: Optional[int] = None
    service: str = ""
    confidence: Confidence = Confidence.LIKELY
    category: str = "misc"        # owasp-a01, cve, misconfig, exposure, recon...
    evidence: str = ""            # raw proof we captured
    remediation: str = ""
    references: list[str] = field(default_factory=list)   # CVE / advisory URLs
    exploit_hints: list[str] = field(default_factory=list)  # msf modules, commands
    cvss: Optional[float] = None
    module: str = ""              # which SpecterX check raised it
    exploited: bool = False       # set when an exploit module proved access
    proof: str = ""               # captured proof of exploitation (e.g. `id` output)
    ts: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        # Allow callers to pass plain ints for convenience; normalise to enums.
        if not isinstance(self.severity, Severity):
            self.severity = Severity(int(self.severity))
        if not isinstance(self.confidence, Confidence):
            self.confidence = Confidence(int(self.confidence))

    @property
    def fingerprint(self) -> str:
        """Stable id used to de-duplicate findings across runs."""
        raw = f"{self.target}|{self.port}|{self.category}|{self.title}"
        return hashlib.sha1(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = int(self.severity)
        d["severity_label"] = self.severity.label
        d["confidence"] = int(self.confidence)
        d["confidence_label"] = self.confidence.label
        d["fingerprint"] = self.fingerprint
        return d


@dataclass
class Host:
    """A target host and everything attached to it."""

    address: str
    hostname: str = ""
    is_up: bool = False
    os_guess: str = ""
    services: dict[str, Service] = field(default_factory=dict)  # key -> Service
    findings: list[Finding] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    def add_service(self, svc: Service) -> None:
        self.services[svc.key] = svc

    def add_finding(self, f: Finding) -> None:
        f.target = f.target or self.address
        self.findings.append(f)

    @property
    def open_ports(self) -> list[int]:
        return sorted(s.port for s in self.services.values() if s.state == "open")

    def has_port(self, *ports: int) -> bool:
        op = set(self.open_ports)
        return any(p in op for p in ports)

    def service_on(self, port: int) -> Optional[Service]:
        return self.services.get(f"{port}/tcp") or self.services.get(f"{port}/udp")

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "hostname": self.hostname,
            "is_up": self.is_up,
            "os_guess": self.os_guess,
            "open_ports": self.open_ports,
            "services": {k: v.to_dict() for k, v in self.services.items()},
            "findings": [f.to_dict() for f in self.findings],
            "meta": self.meta,
        }

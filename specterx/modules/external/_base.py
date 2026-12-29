"""Integration layer for established external security tools.

SpecterX's own Python checks are fast and dependency-free, but the real
"one command does the pentester's week" power comes from orchestrating the
best battle-tested tools (nuclei, nikto, nmap NSE, wpscan, sqlmap, ...) and
folding their output into ONE unified, de-duplicated, severity-ranked findings
list — so the analyst never has to run ten tools by hand and reconcile ten
different output formats.

Each wrapper is an ordinary Check. It only ``applies()`` when:
  (a) external-tool integration is enabled  (--no-tools turns it off),
  (b) the binary is actually installed on PATH, and
  (c) the per-tool gating holds (a web tool needs an HTTP service, etc.).

If a tool is not installed the check quietly skips — SpecterX degrades
gracefully and still runs everything else. ``specterx tools`` shows the user
exactly which tools were found and which to install for fuller coverage.
"""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Iterable, Optional, Sequence

from ...core.models import Finding, Host
from ...core.registry import Check
from ..web._common import base_urls


def have(binary: str) -> Optional[str]:
    """Absolute path to ``binary`` if it is on PATH, else None."""
    if not binary:
        return None
    return shutil.which(binary)


def run_tool(
    argv: Sequence[str],
    timeout: int,
    input_text: Optional[str] = None,
) -> tuple[int, str, str]:
    """Run an external tool and return ``(returncode, stdout, stderr)``.

    Never raises for the ordinary failure modes — a misbehaving tool must not
    abort the whole engagement. Special return codes:
      -1  timed out   (partial stdout preserved when the tool provided it)
      -2  binary not found
      -3  other OS error (message in stderr)
    """
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=timeout,
            input=input_text,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired as e:
        out = e.stdout if isinstance(e.stdout, str) else (
            e.stdout.decode("utf-8", "replace") if e.stdout else "")
        return -1, out or "", "tool timed out"
    except FileNotFoundError:
        return -2, "", "binary not found"
    except OSError as e:  # pragma: no cover - environment dependent
        return -3, "", str(e)


class ExternalTool(Check):
    """Base for a wrapper around an installed command-line tool."""

    binary: str = ""          # executable we look for on PATH
    install_hint: str = ""    # shown by `specterx tools`
    phase = "vuln"

    def available(self) -> bool:
        return have(self.binary) is not None

    def applies(self, host: Host) -> bool:
        if not getattr(self.config, "use_tools", True):
            return False
        if self.aggressive and not self.config.aggressive:
            return False
        if not self.available():
            return False
        if self.requires_ports and not host.has_port(*self.requires_ports):
            return False
        return True

    @property
    def timeout(self) -> int:
        return int(getattr(self.config, "tool_timeout", 180))

    def _tmp(self, suffix: str) -> Path:
        """A throwaway path inside the run's output dir (kept off the project)."""
        d = self.config.out_path / ".tooltmp"
        d.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(suffix=suffix, dir=str(d))
        import os
        os.close(fd)
        return Path(name)


class WebTool(ExternalTool):
    """Base for tools that take an HTTP(S) URL; runs once per web service."""

    phase = "web"

    def applies(self, host: Host) -> bool:
        if not super().applies(host):
            return False
        try:
            return bool(base_urls(host))
        except Exception:
            return False

    def run(self, host: Host) -> Iterable[Finding]:
        findings: list[Finding] = []
        for url, port in base_urls(host):
            try:
                findings.extend(self.scan_url(host, url, port) or [])
            except Exception:  # one bad URL must not sink the rest
                continue
        return findings

    def scan_url(self, host: Host, url: str, port: int) -> Iterable[Finding]:
        return []

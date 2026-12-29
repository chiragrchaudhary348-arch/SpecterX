"""Centralised console + file logging built on `rich`.

One shared Console instance so progress bars, tables and log lines don't fight
each other. `get_console()` is used by the CLI and reporter for pretty output.
"""
from __future__ import annotations

import logging
from pathlib import Path

from rich.console import Console
from rich.logging import RichHandler
from rich.theme import Theme

_THEME = Theme({
    "info": "cyan",
    "good": "bold green",
    "warn": "yellow",
    "bad": "bold red",
    "crit": "bold white on red",
    "muted": "dim",
    "sev.critical": "bold white on red",
    "sev.high": "bold red",
    "sev.medium": "yellow",
    "sev.low": "cyan",
    "sev.info": "dim",
})

_console: Console | None = None


def get_console() -> Console:
    global _console
    if _console is None:
        _console = Console(theme=_THEME, highlight=False)
    return _console


def setup_logging(verbose: bool = False, quiet: bool = False,
                  logfile: str | Path | None = None) -> logging.Logger:
    level = logging.DEBUG if verbose else (logging.WARNING if quiet else logging.INFO)
    handlers: list[logging.Handler] = [
        RichHandler(console=get_console(), show_path=False, rich_tracebacks=True,
                    markup=True, show_time=True)
    ]
    if logfile:
        Path(logfile).parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(logfile)
        fh.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
        handlers.append(fh)

    logging.basicConfig(level=level, format="%(message)s",
                        datefmt="[%H:%M:%S]", handlers=handlers, force=True)
    # Quieten noisy libs.
    for noisy in ("httpx", "httpcore", "asyncio", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    return logging.getLogger("specterx")


def get_logger(name: str = "specterx") -> logging.Logger:
    return logging.getLogger(name)

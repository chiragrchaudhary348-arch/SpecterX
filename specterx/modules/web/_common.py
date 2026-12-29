"""Shared helpers for the web checks: deciding which open ports actually speak
HTTP(S), and a configured httpx client.

Rather than hard-coding a port list, we *probe* each open port once (TLS first,
then cleartext) and cache the result on the host. That means a web app on a weird
port (8099, 9443, whatever) is still assessed — the tool follows the evidence, not
a lookup table.
"""
from __future__ import annotations

import socket
import ssl

import httpx

from ...core.config import Config
from ...core.models import Host

# Fast-path hints; detection still confirms, but these bias the probe order.
LIKELY_HTTPS = {443, 4433, 8443, 9443, 10443, 8834}
KNOWN_NON_WEB = {22, 21, 23, 25, 110, 143, 3306, 5432, 6379, 11211, 139, 445,
                 53, 111, 2049, 5900, 6000, 1099, 3632, 6667, 512, 513, 514,
                 1524, 135, 137}


def _http_speaks(sock, host: str) -> bool:
    try:
        sock.settimeout(3.0)
        sock.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\n"
                     f"User-Agent: SpecterX\r\n\r\n".encode())
        data = sock.recv(64)
        return data.startswith(b"HTTP/")
    except OSError:
        return False


def _detect_scheme(host: str, port: int, timeout: float) -> str | None:
    """Return 'https', 'http' or None for a single open port."""
    order = ["https", "http"] if port in LIKELY_HTTPS else ["http", "https"]
    for scheme in order:
        try:
            raw = socket.create_connection((host, port), timeout=timeout)
        except OSError:
            return None
        try:
            if scheme == "https":
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                try:
                    s = ctx.wrap_socket(raw, server_hostname=host)
                except (ssl.SSLError, OSError):
                    raw.close()
                    continue
                ok = _http_speaks(s, host)
                s.close()
                if ok:
                    return "https"
            else:
                ok = _http_speaks(raw, host)
                raw.close()
                if ok:
                    return "http"
        finally:
            try:
                raw.close()
            except OSError:
                pass
    return None


def base_urls(host: Host) -> list[tuple[str, int]]:
    """Return (url, port) for every HTTP(S) service on the host, computed once
    and cached on host.meta."""
    cached = host.meta.get("web_urls")
    if cached is not None:
        return [tuple(x) for x in cached]

    hostref = host.hostname or host.address
    timeout = 3.0
    urls: list[tuple[str, int]] = []
    for port in host.open_ports:
        if port in KNOWN_NON_WEB:
            continue
        svc = host.service_on(port)
        name = (svc.name if svc else "") or ""
        if name in ("https", "ssl/http"):
            scheme = "https"
        elif name in ("http", "http-proxy", "http-alt"):
            scheme = "http"
        else:
            scheme = _detect_scheme(host.address, port, timeout)
        if not scheme:
            continue
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            urls.append((f"{scheme}://{hostref}", port))
        else:
            urls.append((f"{scheme}://{hostref}:{port}", port))
    host.meta["web_urls"] = [list(u) for u in urls]
    return urls


def client(config: Config, verify: bool = False) -> httpx.Client:
    return httpx.Client(
        headers={"User-Agent": config.user_agent},
        timeout=config.read_timeout,
        verify=verify,
        follow_redirects=config.follow_redirects,
        trust_env=False,   # don't route target traffic through any local proxy
    )

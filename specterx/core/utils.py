"""Low-level network helpers shared by the scanning/enum modules.

Pure stdlib + asyncio so the scanner has zero external dependencies and runs on
any machine with Python. These are deliberately small and defensive — a hung
socket during a demo is worse than a missed port.
"""
from __future__ import annotations

import asyncio
import socket
import ssl
from contextlib import suppress


async def tcp_connect(host: str, port: int, timeout: float = 2.0) -> bool:
    """Return True if a TCP handshake to host:port succeeds."""
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        writer.close()
        with suppress(Exception):
            await writer.wait_closed()
        return True
    except (OSError, asyncio.TimeoutError):
        return False


async def grab_banner(host: str, port: int, timeout: float = 4.0,
                      probe: bytes | None = None) -> str:
    """Connect and read whatever the service says. Optionally send a probe first
    (needed for services like HTTP that stay silent until spoken to)."""
    reader = writer = None
    try:
        fut = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        if probe:
            writer.write(probe)
            with suppress(Exception):
                await asyncio.wait_for(writer.drain(), timeout=timeout)
        data = await asyncio.wait_for(reader.read(2048), timeout=timeout)
        return data.decode("latin-1", errors="replace").strip()
    except (OSError, asyncio.TimeoutError):
        return ""
    finally:
        if writer is not None:
            writer.close()
            with suppress(Exception):
                await writer.wait_closed()


def sync_banner(host: str, port: int, timeout: float = 4.0,
                probe: bytes | None = None) -> str:
    """Blocking banner grab for the per-service checks that are easier to write
    synchronously (run in a thread by the engine)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if probe:
                s.sendall(probe)
            data = s.recv(4096)
            return data.decode("latin-1", errors="replace").strip()
    except OSError:
        return ""


def send_recv(host: str, port: int, payload: bytes, timeout: float = 4.0,
              read: int = 4096) -> bytes:
    """Send bytes, return the raw reply. Used by service-specific probes."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(payload)
            return s.recv(read)
    except OSError:
        return b""


def tls_socket(host: str, port: int, timeout: float = 5.0):
    """Return a wrapped TLS socket (cert validation disabled: we are *auditing*
    the endpoint, not trusting it). Caller must close it."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port), timeout=timeout)
    raw.settimeout(timeout)
    return ctx.wrap_socket(raw, server_hostname=host)


def guess_service(port: int) -> str:
    """Best-effort service name from the well-known port number."""
    common = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
        69: "tftp", 79: "finger", 80: "http", 88: "kerberos", 110: "pop3",
        111: "rpcbind", 135: "msrpc", 137: "netbios-ns", 139: "netbios-ssn",
        143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "microsoft-ds",
        465: "smtps", 512: "exec", 513: "login", 514: "shell", 587: "submission",
        631: "ipp", 636: "ldaps", 873: "rsync", 990: "ftps", 993: "imaps",
        995: "pop3s", 1099: "rmiregistry", 1433: "ms-sql", 1521: "oracle",
        1524: "bindshell", 2049: "nfs", 2121: "ftp", 2375: "docker",
        3000: "http", 3128: "squid", 3306: "mysql", 3389: "rdp",
        3632: "distccd", 4369: "epmd", 5060: "sip", 5432: "postgresql",
        5900: "vnc", 5984: "couchdb", 6000: "x11", 6379: "redis",
        6667: "irc", 7001: "weblogic", 8000: "http", 8009: "ajp13",
        8080: "http", 8180: "http", 8443: "https", 8888: "http",
        9000: "http", 9090: "http", 9200: "elasticsearch", 11211: "memcached",
        27017: "mongodb", 50000: "db2", 50070: "hadoop",
    }
    return common.get(port, "unknown")

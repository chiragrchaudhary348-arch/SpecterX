"""SNMP default community-string check (UDP/161).

Because SpecterX's scanner is TCP-based, UDP services like SNMP are probed
directly here with a single crafted SNMPv1 GetRequest for sysDescr.0. A reply to
community 'public'/'private' means a default community string — a classic
information-disclosure (and sometimes write-access) finding. One cheap packet.
"""
from __future__ import annotations

import socket
from typing import Iterable

from ...core.models import Confidence, Finding, Host, Severity
from ...core.registry import Check, register


def _snmp_get(community: str) -> bytes:
    """Build a minimal SNMPv1 GetRequest for sysDescr.0 (1.3.6.1.2.1.1.1.0)."""
    comm = community.encode()
    # varbind: OID sysDescr.0 + NULL
    oid = bytes([0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00])
    null = bytes([0x05, 0x00])
    varbind = bytes([0x30, len(oid) + len(null)]) + oid + null
    varbindlist = bytes([0x30, len(varbind)]) + varbind
    reqid = bytes([0x02, 0x01, 0x01])      # request-id = 1
    errst = bytes([0x02, 0x01, 0x00])      # error-status = 0
    errix = bytes([0x02, 0x01, 0x00])      # error-index = 0
    pdu_body = reqid + errst + errix + varbindlist
    pdu = bytes([0xA0, len(pdu_body)]) + pdu_body
    version = bytes([0x02, 0x01, 0x00])    # v1
    commtlv = bytes([0x04, len(comm)]) + comm
    body = version + commtlv + pdu
    return bytes([0x30, len(body)]) + body


@register
class SnmpCheck(Check):
    name = "snmp-community"
    phase = "enum"
    description = "Probe UDP/161 for default SNMP community strings."

    def applies(self, host: Host) -> bool:
        # UDP isn't in the TCP scan results; probe once regardless unless the user
        # restricted phases. Cheap single packet.
        return True

    def run(self, host: Host) -> Iterable[Finding]:
        out: list[Finding] = []
        for community in ("public", "private"):
            resp = self._query(host.address, community)
            if resp:
                sysdescr = self._extract_string(resp)
                sev = Severity.MEDIUM if community == "public" else Severity.HIGH
                out.append(Finding(
                    title=f"SNMP default community string '{community}' accepted",
                    severity=sev, category="exposure", target=host.address,
                    port=161, service="snmp",
                    description="The device responded to a default SNMP community, "
                                "exposing system information (and possibly write access "
                                "with 'private').",
                    evidence=f"sysDescr: {sysdescr}" if sysdescr else
                             f"Reply to community '{community}'",
                    remediation="Change/disable community strings; use SNMPv3 with auth.",
                    exploit_hints=["snmpwalk -v1 -c public <host>",
                                   "msf: auxiliary/scanner/snmp/snmp_enum"],
                    confidence=Confidence.CONFIRMED, module=self.name,
                ))
        return out

    def _query(self, host: str, community: str) -> bytes:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(2.5)
            s.sendto(_snmp_get(community), (host, 161))
            data, _ = s.recvfrom(4096)
            s.close()
            return data
        except OSError:
            return b""

    def _extract_string(self, resp: bytes) -> str:
        # Best-effort: find the last OCTET STRING in the response (sysDescr value).
        try:
            i = resp.rfind(0x04)
            if i == -1 or i + 1 >= len(resp):
                return ""
            length = resp[i + 1]
            return resp[i + 2:i + 2 + length].decode("latin-1", "replace")
        except Exception:
            return ""

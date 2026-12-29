"""Runtime configuration for a SpecterX run.

A single immutable-ish Config object is threaded through the engine and every
module, so a check never reaches for globals. Values come from CLI flags with
sane defaults tuned for a lab (Metasploitable) engagement.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


# Ports worth scanning fast when the user doesn't ask for a full sweep.
# Covers the full Metasploitable 2/3 attack surface + common web/db/admin ports.
TOP_PORTS: list[int] = [
    21, 22, 23, 25, 53, 69, 79, 80, 88, 110, 111, 113, 123, 135, 137, 139, 143,
    161, 389, 443, 445, 464, 465, 512, 513, 514, 515, 587, 623, 636, 873, 902,
    990, 993, 995, 1026, 1080, 1099, 1433, 1434, 1521, 1524, 1723, 2049, 2121,
    2181, 2375, 2376, 2601, 3000, 3128, 3268, 3306, 3389, 3632, 4369, 4444,
    4505, 4506, 4567, 4848, 5000, 5060, 5432, 5555, 5601, 5672, 5900, 5901,
    5984, 5985, 6000, 6001, 6379, 6667, 7001, 7077, 7199, 8000, 8008, 8009,
    8020, 8080, 8081, 8088, 8089, 8090, 8140, 8161, 8180, 8443, 8500, 8686,
    8888, 9000, 9042, 9090, 9200, 9300, 9418, 9999, 10000, 11211, 27017,
    27018, 28017, 50000, 50070,
]


@dataclass
class Config:
    # --- targets / scope ---
    targets: list[str] = field(default_factory=list)
    allow_public: bool = False

    # --- scanning ---
    ports: list[int] = field(default_factory=lambda: list(TOP_PORTS))
    full_ports: bool = False           # scan 1-65535
    udp: bool = False
    concurrency: int = 500             # async socket concurrency
    connect_timeout: float = 2.0
    read_timeout: float = 4.0
    rate_delay: float = 0.0            # throttle between connects (politeness)
    use_nmap: bool = True             # use nmap for service detection if present

    # --- web ---
    web_threads: int = 20
    dir_wordlist: str = ""             # path; empty -> bundled list
    max_dir_requests: int = 400
    user_agent: str = "SpecterX/2.0 (+authorised-security-assessment)"
    follow_redirects: bool = True

    # --- vuln ---
    cve_lookup: bool = True
    offline: bool = False              # never touch the network for CVE data

    # --- external tool integration (nuclei, nikto, nmap NSE, wpscan, ...) ---
    use_tools: bool = True             # orchestrate installed external tools
    tool_timeout: int = 300            # per-tool wall-clock budget (seconds)
    wpscan_api_token: str = ""         # optional, unlocks wpscan's full vuln DB

    # --- exploitation (opt-in, scope-enforced, safe-by-default) ---
    exploit: bool = False              # enable the exploit phase
    exploit_aggressive: bool = False   # allow exploits that may crash the service
    test_credentials: bool = True      # default-credential checks within exploit phase
    use_msf: bool = True               # generate/run Metasploit resource scripts if present
    auto_msf: bool = False             # actually auto-run msfconsole (vs just emit .rc)

    # --- behaviour ---
    phases: list[str] = field(default_factory=lambda: [
        "recon", "scan", "fingerprint", "enum", "web", "vuln"
    ])
    aggressive: bool = False           # enables noisier/active checks
    output_dir: str = "specterx-report"
    quiet: bool = False
    verbose: bool = False

    @property
    def scan_ports(self) -> list[int]:
        if self.full_ports:
            return list(range(1, 65536))
        return self.ports

    @property
    def out_path(self) -> Path:
        p = Path(self.output_dir)
        p.mkdir(parents=True, exist_ok=True)
        return p

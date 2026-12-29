<div align="center">

# 👻 SpecterX

### Advanced Terminal-Based Automated Penetration-Testing Framework

*Point it at an IP, URL, hostname or network — it runs the entire assessment
pipeline and hands you a severity-ranked report with proof.*

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)
![Checks](https://img.shields.io/badge/checks-27%2B-red)
![Status](https://img.shields.io/badge/for-authorised%20testing%20only-critical)

</div>

---

> ⚠️ **Legal notice (read first).** SpecterX is an offensive-security tool built for
> **education and authorised testing only**. Use it **exclusively** on systems you
> own or have **explicit written permission** to test (your own lab, Metasploitable,
> a CTF, or a scoped engagement). Unauthorised scanning or exploitation is illegal
> in most countries. The authors accept no liability for misuse. SpecterX ships with
> a scope guard that blocks public targets by default — please keep it that way.

---

## 📑 Table of Contents
- [What is SpecterX?](#-what-is-specterx)
- [Why it's different](#-why-its-different)
- [Features](#-features)
- [How it works](#-how-it-works-the-decision-engine)
- [Installation](#-installation)
- [Usage](#-usage)
- [Exploitation mode](#-exploitation-mode)
- [Sample report](#-sample-report)
- [Project structure](#-project-structure)
- [Extending SpecterX](#-extending-specterx)
- [Testing on Metasploitable](#-testing-on-metasploitable)
- [Ethics & disclaimer](#-ethics--disclaimer)
- [License](#-license)

---

## 🎯 What is SpecterX?

SpecterX is a **framework**, not a single-purpose script. You give it a target and it
automatically walks through the phases a human pentester follows:

```
Recon ─▶ Port Scan ─▶ Service Fingerprint ─▶ Enumeration ─▶ Web Testing ─▶ Vuln Matching ─▶ Exploitation ─▶ Report
```

Each phase feeds the next. By the end you get a coloured terminal summary, a
machine-readable `report.json`, and a polished self-contained `report.html` with a
risk score, executive summary and — in exploit mode — **proof of access**.

It is written in **pure Python** with a tiny dependency set, so the core works on
any machine with no external tools. If `nmap` or `metasploit` are present, SpecterX
uses them automatically for extra power.

## 💡 Why it's different

Most student tools wrap one utility. SpecterX stands out because:

- **Modular plugin architecture** — every capability is a self-contained *check*.
  Adding a new one is a 10-line class; the engine discovers it automatically.
- **A real decision engine** — what runs next is decided by what was *found*, not
  hard-coded. Open 445 → SMB checks fire. See `vsftpd 2.3.4` → the backdoor exploit
  lights up. HTTP on any port → the whole web suite engages.
- **Confidence levels** — every finding is `Possible` / `Likely` / `Confirmed`, so
  you know what's a guess and what's proven. No blind false positives.
- **Safe-by-default exploitation** — proves vulnerabilities by running a harmless
  read-only command (`id`), never by causing damage.
- **Looks professional** — a report you can actually submit or hand to a client.

## 🚀 Features

| Area | What it does |
|------|--------------|
| **Recon** | DNS A/AAAA/MX/NS/TXT, reverse PTR, SPF hygiene, host profiling |
| **Scanning** | Pure-Python async TCP connect scanner (no nmap needed) + optional nmap `-sV` enrichment |
| **Fingerprinting** | Banner grabbing → product/version → CPE |
| **Service enum** | FTP, SSH, Telnet, SMTP, SMB (+Samba RCE), MySQL/Postgres/Redis/Mongo/memcached, r-services, distccd, UnrealIRCd, VNC, X11, NFS, Java RMI, SNMP |
| **Web** | Security headers, TLS/cert audit, tech & app detection, exposed panels (`.git`, `.env`, phpMyAdmin, Tomcat), directory brute-force with soft-404 filtering, risky HTTP methods |
| **OWASP (active)** | Error-based SQL injection, reflected XSS, path traversal/LFI |
| **Advanced CVEs** | Shellshock (CVE-2014-6271), Heartbleed (CVE-2014-0160) |
| **Vuln matching** | Offline product/version → CVE signature DB (works offline) + optional live NVD lookup |
| **🧰 Tool orchestration** | Auto-drives 12 installed best-of-breed tools and folds their output into one ranked report: **subfinder**, **nuclei** (thousands of templates), **nikto**, **nmap NSE** `vuln`, **whatweb**, **wafw00f**, **testssl.sh**, **searchsploit** (exploit intel), **wpscan**, **sqlmap**, **ffuf**, **enum4linux-ng**. Missing tools are skipped automatically (`specterx tools` shows what's found) |
| **💥 Exploitation** | Safe PoC RCE (vsftpd / UnrealIRCd / distccd / bind-shell — runs `id` as proof), **default-credential testing** (FTP/SSH/Telnet/MySQL/Tomcat), **Metasploit integration** (auto-generates `exploit.rc`, optional auto-run) |
| **Reporting** | Severity-sorted terminal summary + ⚡ exploitation table; HTML report with risk gauge, exec summary & severity chart; JSON output |
| **UX** | Interactive wizard (`specterx` with no args), rich coloured TUI with live progress |
| **Safety** | Scope guard blocks out-of-scope/public targets unless explicitly authorised; exploit mode is opt-in with a confirmation prompt |
| **Run diffing** | SQLite history — "what changed since the last scan" |

## 🧠 How it works — the decision engine

```
                 ┌─────────────┐
   target ─────▶ │   RECON     │  DNS, reverse-DNS, profile
                 └──────┬──────┘
                        ▼
                 ┌─────────────┐
                 │  PORT SCAN  │  async TCP sweep → open ports
                 └──────┬──────┘
                        ▼
                 ┌─────────────┐
                 │ FINGERPRINT │  banners → product + version (+nmap)
                 └──────┬──────┘
                        ▼
      ┌───────────────— decision —───────────────┐
      ▼                     ▼                     ▼
┌───────────┐        ┌───────────┐         ┌───────────┐
│ SERVICE   │        │   WEB     │         │   VULN    │
│ ENUM      │        │ (if HTTP) │         │ MATCHING  │
│ (per port)│        │           │         │ CVE/sig   │
└─────┬─────┘        └─────┬─────┘         └─────┬─────┘
      └──────────────┬─────┴───────────────┬─────┘
                     ▼                      ▼
              ┌─────────────┐        ┌─────────────┐
              │  EXPLOIT    │ ─────▶ │   REPORT    │
              │ (opt-in)    │        │ html+json   │
              └─────────────┘        └─────────────┘
```

Every check declares a `phase` and when it `applies()`. The engine re-evaluates
`applies()` after each phase, so later checks react to earlier discoveries — that
emergent graph of "what runs next" is the automation.

## 🧰 External tool integration

A pentester's week is mostly *running one tool at a time* — nmap, then nuclei,
then nikto, then sqlmap — and reconciling a different output format each time.
SpecterX collapses that into **one command**. When a supported tool is installed,
the matching module runs it automatically, parses its native output, and emits
the results as normal SpecterX findings — so everything lands in the **same
unified, de-duplicated, severity-ranked report**.

| Tool | Adds | When it runs |
|------|------|--------------|
| `subfinder` | Passive subdomain enumeration — maps the full attack surface | hostname targets |
| `nuclei` | Thousands of maintained vuln templates (CVEs, exposures, takeovers) | any web service |
| `nikto` | Web-server misconfig, dangerous files, outdated software | any web service |
| `nmap` NSE | `--script vuln` against discovered open ports | any open port |
| `whatweb` | CMS / framework / version fingerprinting | any web service |
| `wafw00f` | WAF detection (tunes later checks) | any web service |
| `testssl.sh` | Deep TLS/SSL audit — Heartbleed/ROBOT/POODLE, weak ciphers, cert issues | HTTPS services |
| `searchsploit` | Public-exploit intel from Exploit-DB, matched to detected versions (offline) | versioned services |
| `wpscan` | WordPress core/theme/plugin CVEs | `--aggressive`, WordPress sites |
| `sqlmap` | Confirmed SQL injection points | `--aggressive` |
| `ffuf` | Fast content discovery (dirs, files, hidden paths) | `--aggressive` |
| `enum4linux-ng` | SMB shares, users, null sessions | ports 139/445 |

**Nothing is required.** Any tool that isn't installed is silently skipped, and
SpecterX's own pure-Python checks still cover the ground. Run `specterx tools` to
see what's detected and get install hints for the rest. Turn the layer off with
`--no-tools`; cap each tool's runtime with `--tool-timeout`.

```bash
specterx tools                               # what's installed?
specterx scan 10.0.0.5 --aggressive          # uses everything available
specterx scan site.local --wpscan-token XXX  # full WordPress vuln DB
```

## 📦 Installation

SpecterX is tested on **Kali Linux** (and any Linux/macOS with Python 3.10+).

```bash
# 1. Get the code
git clone https://github.com/chiragrchaudhary348-arch/SpecterX.git
cd SpecterX

# 2. Create a virtual environment (required on Kali / PEP 668 systems)
python3 -m venv .venv
source .venv/bin/activate

# 3. Install (add the [exploit] extra for SSH + MySQL credential testing)
pip install -e ".[exploit]"
```

> Optional but recommended (all pre-installed on Kali, all auto-detected):
> `nmap`, `nuclei`, `nikto`, `whatweb`, `wafw00f`, `testssl.sh`, `subfinder`,
> `searchsploit` (exploitdb), `wpscan`, `sqlmap`, `ffuf`, `enum4linux-ng`, and
> `metasploit-framework` (for `--auto-msf`). SpecterX works fully without any of
> them — run `specterx tools` to see what's active.

## 🖥️ Usage

```bash
# Interactive wizard — asks a few questions, no flags to remember
specterx

# Full automated assessment
specterx scan 192.168.56.101

# With exploitation (safe proof-of-concept + default creds)
specterx scan 192.168.56.101 --exploit

# A website, aggressive web tests
specterx scan https://testsite.local --aggressive

# A public target you are AUTHORISED to test
specterx scan scanme.nmap.org --allow-public

# A whole lab subnet
specterx scan 192.168.56.0/24 -o acme-report

# See which external tools (nuclei, nikto, nmap, wpscan, sqlmap…) are installed
specterx tools

# Exploit + auto-run mapped Metasploit modules
specterx scan 192.168.56.101 --exploit --auto-msf

# List every check / plugin
specterx list-checks
```

**Common flags**

| Flag | Meaning |
|------|---------|
| `--exploit`, `-x` | Enable the exploitation phase |
| `--exploit-aggressive` | Allow exploits that may crash the service |
| `--aggressive`, `-a` | Enable intrusive web checks (LFI/traversal) |
| `--auto-msf` | Actually run the generated Metasploit script |
| `--ports`, `-p` | e.g. `22,80,8000-8100` |
| `--full` | Scan all 65535 ports |
| `--allow-public` | Authorise scanning a public target |
| `--scope`, `--scope-file` | Declare an explicit allow-list |
| `--offline` | Never use the internet (no NVD) |
| `-o` | Report output directory |
| `-y` | Skip the exploit confirmation prompt |

## 💥 Exploitation mode

`--exploit` is **opt-in and scope-enforced**. On success it runs a harmless,
read-only command (`id; uname -a; hostname`) and records the output as **proof of
access** — it never deletes, modifies or persists. It also:

- tests a small, curated list of **default credentials** on exposed services,
- generates a ready-to-run **Metasploit resource script** (`exploit_<host>.rc`),
- optionally runs it for you with `--auto-msf`.

A confirmation prompt guards it (bypass with `-y`). **Only use it on systems you own
or are explicitly authorised to test.**

Scanning **public** targets is supported too — just assert authorisation with
`--allow-public` or by listing the host in `--scope`. This one-flag opt-in is a
deliberate safety rail that mirrors how real engagements and bug-bounty scopes work.

## 📊 Sample report

The HTML report includes a risk gauge (0–100), an executive summary, a severity
chart, a ⚡ *Exploitation — Proven Access* section (with captured proof), and every
finding with evidence, remediation, CVE references and the exact Metasploit module
to verify it. See `sample-report.html` in this repo.

## 🏗️ Project structure

```
specterx/
├── core/            engine (orchestrator), config, scope guard, models,
│                    plugin registry, SQLite store, network utilities
├── modules/
│   ├── recon/       DNS, host profiling
│   ├── scan/        async port scan, nmap integration, fingerprinting
│   ├── services/    per-protocol enumeration (ftp, ssh, smb, sql, snmp, …)
│   ├── web/         headers, TLS, tech-detect, dir-scan, OWASP, shellshock, heartbleed
│   ├── vuln/        offline signatures + online NVD
│   ├── exploit/     safe PoC exploits, default-credential tests, Metasploit bridge
│   └── external/    orchestration wrappers: subfinder, nuclei, nikto, nmap NSE,
│                    whatweb, wafw00f, testssl, searchsploit, wpscan, sqlmap,
│                    ffuf, enum4linux (parse → unified findings)
├── report/          terminal + HTML (Jinja2) + JSON reporters
└── data/            vuln signatures, wordlists
tests/               unit tests
```

## 🧩 Extending SpecterX

Adding a capability is a small class — the engine finds it automatically:

```python
from specterx.core.registry import Check, register
from specterx.core.models import Finding, Severity

@register
class MyCheck(Check):
    name = "my-check"
    phase = "enum"
    requires_ports = (8080,)          # only runs if 8080 is open

    def run(self, host):
        yield Finding(
            title="Something interesting on 8080",
            severity=Severity.MEDIUM,
            target=host.address, port=8080,
        )
```

## 🧪 Testing on Metasploitable

1. Run **Metasploitable 2/3** in VirtualBox on a **host-only** network.
2. Inside the VM: `ip addr` → note the `192.168.x.x` address.
3. `specterx scan <that-ip> --exploit`

Expect Critical/High findings: vsftpd 2.3.4 backdoor, Samba usermap RCE, UnrealIRCd
backdoor, distccd RCE, open bind shell (1524), default credentials, DVWA/Mutillidae,
Tomcat manager, exposed MySQL — many of them **exploited with proof**. Benchmark the
results against `nmap -sV` for your write-up.

## ⚖️ Ethics & disclaimer

This project is for **learning and authorised security testing**. Do not point it at
systems you do not own or lack written permission to test. The scope guard exists to
protect you — leave it on. The authors and contributors are **not responsible** for
any damage or legal consequences resulting from misuse.

## 📄 License

Released under the **MIT License** — see [`LICENSE`](LICENSE).

<div align="center">
<sub>Built as a learning project to understand how automated security assessment
works end-to-end. Hack responsibly. 🛡️</sub>
</div>

```
    ██████╗  ██████╗ ██╗   ██╗███╗   ██╗████████╗██╗   ██╗
    ██╔══██╗██╔═══██╗██║   ██║████╗  ██║╚══██╔══╝╚██╗ ██╔╝
    ██████╔╝██║   ██║██║   ██║██╔██╗ ██║   ██║    ╚████╔╝
    ██╔══██╗██║   ██║██║   ██║██║╚██╗██║   ██║     ╚██╔╝
    ██████╔╝╚██████╔╝╚██████╔╝██║ ╚████║   ██║      ██║
    ╚═════╝  ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝   ╚═╝      ╚═╝
```

# Bounty Boys — Automated Web Reconnaissance

A modular, Bash-based recon pipeline for bug bounty hunters. It chains together best-in-class open-source tools — covering passive subdomain enumeration, service fingerprinting, historical URL analysis, crawling, parameter classification, directory fuzzing, vulnerability scanning, and optional active exploitation detection — and produces a self-contained, navigable HTML report at the end.

> ⚠️ **Use only on targets you are explicitly authorized to test.**

---

## Features

- **Zero configuration required** — interactive menu on first run, or fully scriptable via flags
- **Multi-target support** — pass a single domain or a file with hundreds of them
- **Smart skipping** — private/loopback IPs skip irrelevant phases (e.g. Wayback lookup)
- **Risk scoring** — every live target gets an automatic priority score based on findings
- **Clean HTML report** — dark-themed, fully navigable, one file per scan
- **Graceful degradation** — optional tools (katana, gf, dalfox) are used when present, skipped otherwise

---

## Installation

```bash
git clone https://github.com/ercashiporrasmith69/Bounty_Boys.git
cd bounty-boys
chmod +x setup.sh recon.sh
./setup.sh
source ~/.bashrc   # or ~/.zshrc depending on your shell
```

`setup.sh` auto-detects your shell and package manager (apt / dnf / pacman), then installs Go, all required tools, gf patterns and SecLists. Re-running it is safe — already installed components are skipped.

**Supported systems:** Kali Linux · Parrot OS · Ubuntu 22.04+

---

## Quick start

```bash
# Interactive menu (recommended for first use)
./recon.sh

# Single domain, full scan
./recon.sh example.com

# Multiple domains from a file
./recon.sh -f targets.txt

# Passive-only mode (~10–15 min, no active requests)
./recon.sh example.com --passive-only

# Enable optional active modules
./recon.sh example.com --sqlmap --xss --redirect

# Silent output for scripting or automation
./recon.sh example.com --silent
```

---

## Flags

| Flag | Description |
|---|---|
| `-f <file>` | File with one domain per line |
| `--passive-only` | Passive enumeration only (no active scanning) |
| `--no-nuclei` | Skip Nuclei |
| `--no-fuzzing` | Skip directory/file fuzzing |
| `--sqlmap` | Enable SQLMap (disabled by default) |
| `--xss` | Enable dalfox XSS detection (disabled by default) |
| `--redirect` | Enable open redirect checks (disabled by default) |
| `--no-wayback` | Skip Wayback Machine / CDX API lookup |
| `--threads N` | Number of threads (default: 50) |
| `--verbose` | Extra per-phase output |
| `--silent` | Final results only — suitable for piping |
| `--help` | Show usage information |

---

## Pipeline

```
Phase 00 · Tool check
Phase 01 · Subdomain enumeration      amass (passive + active) · assetfinder · subfinder
Phase 02 · Live service detection     httpx  — HTTP status, title, server, tech
Phase 03 · Technology fingerprinting  whatweb
Phase 04 · Historical URL analysis    Wayback Machine CDX API  — sensible files, params
Phase 05 · Endpoint crawling          katana  — JS files, forms, API endpoints
Phase 06 · Parameter classification   gf  →  sqli / xss / redirect / ssrf / rce buckets
Phase 07 · Directory & file fuzzing   ffuf + raft-small wordlists, filtered to target only
Phase 08 · Vulnerability scanning     nuclei  — CVEs, misconfig, exposure templates
Phase 09 · SQL injection detection    sqlmap  (opt-in: --sqlmap)
Phase 10 · XSS detection              dalfox  (opt-in: --xss)
Phase 11 · Open redirect detection    (opt-in: --redirect)
           Risk scoring per target
           HTML report generation
```

SQLMap, dalfox and open redirect checks are **disabled by default** due to their active and potentially disruptive nature. Enable them only on targets where you have explicit written permission.

---

## Output structure

Each run creates a timestamped directory and a full HTML report:

```
recon_<domain>_<timestamp>/
├── 01_subdominios/       unique subdomains (amass, assetfinder, subfinder)
├── 02_servicios_web/     live services with status, title and server info
├── 03_tecnologias/       whatweb raw output
├── 04_wayback/           historical URLs, sensitive files, parameterized URLs
├── 05_crawling/          crawled endpoints, JS files, parameterized URLs
├── 06_parametros_gf/     gf-classified parameter lists per vuln type
├── 07_fuzzing/           ffuf JSON results per target
├── 08_nuclei/            raw findings, sorted by severity, deduplicated
├── 09_sqlmap/            candidates and confirmed SQLi targets
├── 10_xss/               dalfox findings
├── 11_redirect/          confirmed open redirects
└── reporte/
    ├── BOUNTY_BOYS_<domain>.html   full navigable report
    └── risk_score.txt              priority ranking of live targets
```

---

## Tools

**Required** (installed by setup.sh):
`amass` · `assetfinder` · `httpx` · `whatweb` · `nuclei` · `ffuf` · `curl` · `python3`

**Optional** (extend coverage when available):
`subfinder` · `katana` · `gf` + patterns · `dalfox` · `sqlmap`

**Wordlists:** SecLists at `~/SecLists/` (installed by setup.sh, ~1 GB).

---

## Risk scoring

The HTML report ranks every live target by a calculated priority score:

| Signal | Points |
|---|---|
| Confirmed SQL injection | +3 |
| Confirmed XSS | +2 |
| Confirmed open redirect | +2 |
| Nuclei critical / high finding | +2 |
| Any other Nuclei finding | +1 |
| URLs with GET parameters found | +1 |
| Interesting technology detected (WordPress, Jenkins, Grafana…) | +1 |

Start your manual review from the top of the risk list.

---

## Notes

- Nuclei findings can include false positives — always verify before reporting.
- SQLMap runs in detection-only mode. Exploitation requires manual action and explicit authorization.
- JS files are worth reviewing manually: they often expose internal API endpoints, tokens or credentials.
- Pay extra attention to subdomains containing words like `admin`, `dev`, `staging`, `api`, `internal` — they tend to receive less hardening than production assets.
- On IP targets, subdomain enumeration and Wayback lookups are automatically skipped (irrelevant and time-wasting).

---

## Legal

This tool is intended for authorized security testing only. Running it against systems you do not have permission to test is illegal in most jurisdictions. The author accepts no responsibility for misuse.

---

*Marcos Rodríguez Rodríguez · Bug bounty personal project*

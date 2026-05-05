# 🔒 quick-audit

> **One-command web vulnerability scanner** — single Python file, zero dependencies.

[![Python 3.7+](https://img.shields.io/badge/Python-3.7%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![No Dependencies](https://img.shields.io/badge/Dependencies-0-lightgrey.svg)](#)
[![GitHub Sponsors](https://img.shields.io/github/sponsors/TrueNix?label=Sponsor&logo=github-sponsors&style=flat)](https://github.com/sponsors/TrueNix)

## Features

| Module | What it checks |
|---|---|
| **TLS/SSL** | Protocol support (1.0–1.3), cipher suite, certificate details, grade |
| **CORS** | Wildcard origin, origin reflection, credentials misconfiguration |
| **Security Headers** | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, etc. |
| **Cookie Flags** | Missing `Secure`, `HttpOnly`, `SameSite` attributes |
| **Open Redirect** | Tests 30+ common redirect parameters for unsafe external redirects |
| **Reflected XSS** | Injects payloads into query params, checks for reflection |
| **Directory Listing** | Scans common paths for exposed directory indexes |
| **Tech Fingerprint** | Detects server software, frameworks, CDNs from headers & body |

## Usage

```bash
# Basic scan
python quick_audit.py https://example.com

# Save report to custom file
python quick_audit.py https://example.com -o report.html

# Increase timeout, show progress
python quick_audit.py https://example.com --timeout 15 --verbose

# View all options
python quick_audit.py --help
```

### Options

```
positional arguments:
  url                   Target URL to scan (scheme optional)

options:
  -o, --output          Output HTML report file (default: quick-audit-report.html)
  --timeout             Request timeout in seconds (default: 10)
  -v, --verbose         Show progress messages
  --version             Show version number
```

## Output

The tool generates a **beautiful dark-theme HTML report** with:

- 🎯 **Security Score** (0–100) with color-coded severity breakdown
- 📊 **Severity grid** — Critical / High / Medium / Low / Info counts
- 📋 **All findings** — sorted by severity with descriptions
- 🛡️ **Security headers** — present vs missing in a table
- 🔐 **TLS details** — version, cipher, cert info
- 🍪 **Cookie flags** — Secure / HttpOnly / SameSite status
- 🔍 **Collapsible module results** — expand each check
- 🏗️ **Tech fingerprint** — detected frameworks and technologies

## Requirements

- **Python 3.7+**
- **Zero external dependencies** — uses only `urllib`, `ssl`, `html`, `json`, `re`, `argparse`

## Installation

No installation needed! Just download the single file:

```bash
curl -O https://raw.githubusercontent.com/TrueNix/quick-audit/main/quick_audit.py
python quick_audit.py https://target.com
```

Or clone the repo:

```bash
git clone https://github.com/TrueNix/quick-audit.git
cd quick-audit
python quick_audit.py https://target.com
```

## ⚠️ Disclaimer

**For authorized testing only.** Always obtain proper permission before scanning any system you do not own or have explicit authorization to test. The authors are not responsible for misuse of this tool.

---

## 💖 Support This Project

If you find `quick-audit` useful, consider supporting its development:

### GitHub Sponsors

[![GitHub Sponsors](https://img.shields.io/badge/%E2%9D%A4%EF%B8%8F-Sponsor%20me%20on%20GitHub-2ea44f?style=for-the-badge&logo=github-sponsors)](https://github.com/sponsors/TrueNix)

### Buy Me a Coffee

[![BuyMeACoffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-ffdd00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/truenix)

### Cryptocurrency Donations

| Currency | Address |
|---|---|
| 🟠 **Bitcoin (BTC)** | `bc1qxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx` |
| 🔵 **Ethereum (ETH)** | `0xYourEthereumAddressHereXXXXXXXXXXXXX` |
| 🟢 **USDT (TRC-20)** | `TYourTronAddressHereXXXXXXXXXXXXXXXXXX` |
| 🟡 **Dogecoin (DOGE)** | `DYourDogeAddressHereXXXXXXXXXXXXXXXXXX` |

```
BTC:  bc1qxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
ETH:  0xYourEthereumAddressHereXXXXXXXXXXXXX
DOGE: DYourDogeAddressHereXXXXXXXXXXXXXXXXXX
```

*Every donation helps keep this project free and open-source! 🙏*

---

## License

[MIT License](LICENSE) — use it freely, contribute back if you can.

## Author

**[TrueNix](https://github.com/TrueNix)** — Security enthusiast & open-source developer.

---

<p align="center">Made with ❤️ and ☕ by <a href="https://github.com/TrueNix">TrueNix</a></p>

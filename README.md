<h1 align="center">🦉 ODNSHuntX</h1>

<p align="center"><b>DNSSEC Audit & Advanced Subdomain Discovery</b><br/>
DNSSEC chain · DS/DNSKEY/RRSIG/NSEC3 · CAA · wildcard · zone transfer · cloud · HTTP probe</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ORecon"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Deps-dnspython%20%2B%20requests-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps dnspython + requests"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODNSHuntX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only domains you own or are explicitly permitted to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **ODNSHuntX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

ODNSHuntX is a DNSSEC-first DNS reconnaissance suite. Beyond threaded subdomain
brute-forcing it audits the full DNSSEC chain of trust — DS, DNSKEY, RRSIG, the
AD flag, NSEC/NSEC3 and CAA — and scores it A–F. It detects IPv4/IPv6 wildcard
DNS, attempts AXFR zone transfers across every authoritative name server,
resolves the full record set (A/AAAA/CNAME/MX/TXT/NS/SOA/PTR), fingerprints
cloud/CDN providers from CNAMEs, probes HTTP, runs a light port check and
exports JSON/CSV/TXT and an interactive HTML report.

---

## 💭 Why I built this

Most subdomain tools stop at "does it resolve?". I wanted the next layer: is the
zone actually signed, is the chain of trust intact to the parent, can any CA
issue certs for it, is a name server leaking the whole zone over AXFR, and which
cloud is each host on — scored and reportable in one pass. That's ODNSHuntX, a
DNSSEC auditor that also enumerates, not a basic enumerator.

---

## ✨ Features

- **DNSSEC chain audit** — DS / DNSKEY (KSK/ZSK) / RRSIG / AD flag / NSEC / NSEC3, scored A–F
- **CAA audit** — flags names any CA may issue for
- **Threaded brute-force** with a live table, DNSSEC status per host, progress + ETA
- **Wildcard detection** (IPv4 + IPv6, multi-probe confirmation)
- **Zone transfer (AXFR)** attempts across all authoritative NS
- **Full records** — A/AAAA/CNAME/MX/TXT/NS/SOA/PTR, round-robin resolvers, retries
- **Cloud/CDN detection** from CNAMEs (AWS, Azure, Cloudflare, Fastly, Akamai, …)
- **HTTP probe** (status/title/server) and a lightweight **port scan**
- **Permutation** wordlist generator and **reverse-DNS** batch over a CIDR
- **Exports** — JSON / CSV / TXT / interactive HTML, plus session scan history
- Interactive menu-driven TUI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+, [dnspython](https://pypi.org/project/dnspython/) and [requests](https://pypi.org/project/requests/) (HTTP probing)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ODNSHuntX` from the
[v1.0 release](https://github.com/owlsecx/ODNSHuntX/releases/tag/v1.0):

```bash
chmod +x ODNSHuntX
./ODNSHuntX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/ODNSHuntX.git
cd ODNSHuntX
python3 -m odnshuntx --help        # run in place
pip install .                  # or install the `ODNSHuntX` command
```

---

## 🚀 Usage

```bash
ODNSHuntX              # interactive menu
ODNSHuntX --version    # print version and exit

# then pick a module:
#   [1] Brute-Force   [2] Single Lookup   [3] Wildcard   [4] Zone Transfer
#   [5] Permutation   [6] Reverse DNS     [D] DNSSEC Chain Audit   [C] CAA Audit
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`odnshuntx/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
ODNSHuntX.desktop
odnshuntx/
odnshuntx/__init__.py
odnshuntx/__main__.py
odnshuntx/audit_modules.py
odnshuntx/banner.py
odnshuntx/bruteforce_runner.py
odnshuntx/cloud_detect.py
odnshuntx/colour_design_system.py
odnshuntx/config_model.py
odnshuntx/display.py
odnshuntx/dns_engine.py
odnshuntx/entry_point.py
odnshuntx/export.py
odnshuntx/help_text.py
odnshuntx/helpers.py
odnshuntx/http_probe.py
odnshuntx/logging_setup.py
odnshuntx/lookup_modules.py
odnshuntx/main_menu.py
odnshuntx/optional_deps.py
odnshuntx/permutations.py
odnshuntx/port_scanner.py
odnshuntx/report_modules.py
odnshuntx/result_model.py
odnshuntx/scan_modules.py
odnshuntx/session_state.py
```

---

## 🔍 Transparency

ODNSHuntX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses the Python standard library plus dnspython and requests.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ODNSHuntX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).

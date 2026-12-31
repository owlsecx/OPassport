<h1 align="center">🦉 OPassport</h1>

<p align="center"><b>IP Geolocation Intelligence Suite</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OPassport/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OPassport is an IP and domain geolocation intelligence suite. It resolves geolocation through multiple API providers with automatic fallback and adds WHOIS, a quick port check and offline IP classification with a risk score. With a GeoLite2 database it also works fully offline. Running it without flags opens its dark-mode GUI.


## ✨ Features

- Multi-API IP/domain geolocation with automatic fallback
- Offline IP classification and RFC/special-use categorisation with no network access
- Offline IP risk-scoring demonstration
- **Offline locations** from the free MaxMind GeoLite2 databases, so no address leaves your computer
- WHOIS from the responsible registry, RDAP where there is none
- Batch lookups from the window or a file
- Export to a self-contained HTML page, CSV, JSON and TXT
- Dark-mode GUI alongside CLI flags for scripting


## ⚙️ Requirements

- **Linux** with a desktop session (GUI); the offline `--classify` and `--risk-demo` modes need no display
- **Python 3.8+** with `tkinter` (on some distributions install the `python3-tk` package) and `requests` for online lookups

## 📥 Install

```bash
git clone https://github.com/owlsecx/OPassport.git
cd OPassport
pip install .          # installs the `OPassport` command
# or run it without installing:
python3 -m opassport
```

## 🚀 Usage

```bash
OPassport                                  # open the GUI
OPassport --classify 8.8.8.8
OPassport --lookup example.com --json-out out.json
OPassport --risk-demo 10.0.0.1
OPassport --file targets.txt -o report.html
OPassport --lookup 8.8.8.8 1.1.1.1 --offline   # GeoLite2-City.mmdb, no network
OPassport --whois example.com
OPassport --help

# without installing:
python3 -m opassport --help
```

### Offline databases

Download `GeoLite2-City.mmdb` (and `GeoLite2-ASN.mmdb` for the network owner) with a
free MaxMind account and put them in `~/.local/share/GeoIP` or `/usr/share/GeoIP`, or
name them with `--db` / `--asn-db`, `$GEOIP_DB` / `$GEOIP_ASN_DB`. Without `--offline`
they are used only when no online service answers.

## 🗂️ Project layout

A Python package (`opassport/`): `constants`, `deps`, `entry_point`, `geo`, `geolite`, `gui`, `htmlkit`, `net`, `reports`, `session`, `whois`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OPassport/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).

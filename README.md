<h1 align="center">🦉 OPassport</h1>

<p align="center"><b>IP Geolocation Intelligence Suite</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OPassport is an IP and domain geolocation intelligence suite. It resolves geolocation through multiple API providers with automatic fallback and adds WHOIS, DNS, threat-intelligence and offline IP-risk classification. Running it without flags opens its dark-mode GUI.


## ✨ Features

- Multi-API IP/domain geolocation with automatic fallback
- Offline IP classification and RFC/special-use categorisation with no network access
- Offline IP risk-scoring demonstration
- WHOIS, DNS record and threat-intelligence lookups
- CSV/JSON/TXT export, including writing JSON results to a file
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
OPassport --help

# without installing:
python3 -m opassport --help
```

## 🗂️ Project layout

A Python package (`opassport/`): `constants`, `deps`, `entry_point`, `geo`, `gui`, `net`, `session`, `whois`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).

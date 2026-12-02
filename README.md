<h1 align="center">🦉 OKerberang</h1>

<p align="center"><b>Kerberos AS-REP / Kerberoast Analyzer</b><br/>
offline · etype mapping · hashcat modes · exposure grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OKerberang/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only Kerberos material from Active Directory assessments you are authorised to run. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OKerberang is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

Kerberoasting and AS-REP roasting leave behind recognisable material: `$krb5tgs$` and `$krb5asrep$` blobs, SPNs, and an encryption type that tells you how crackable each one is. OKerberang reads that material, classifies it, maps the etype (RC4 vs AES-128/256 — the difference between "crack it tonight" and "don't bother"), and writes the right `hashcat` mode for each — 18200, 13100, 19600, 19700. From an LDIF/CSV it also grades which accounts are exposed in the first place. It pairs naturally with **OLDAPEnum**, which exports the roastable account list that feeds in here.

---

## 💭 Why I built this

Kerberoast and AS-REP dumps show up mid-engagement and I was tired of hand-mapping etypes to hashcat modes. I wanted an offline analyser that classifies the material, grades crackability, and writes the right mode — without talking to a KDC. That is OKerberang.

— Khaled.s.Haddad

---

## ✨ Features

- **Offline AS-REP / Kerberoast analysis** — no live KDC traffic
- **Etype mapping** — RC4 vs AES-128/256 with crackability guidance
- **Hashcat modes** — 18200, 13100, 19600, 19700 written for you
- **LDIF/CSV exposure grading** for roastable accounts
- SARIF / JSON export, demo and built-in self-test
- Pairs with OLDAPEnum for roastable account lists
- Standard library only — one static binary, fully offline

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OKerberang` from the
[v1.0 release](https://github.com/owlsecx/OKerberang/releases/tag/v1.0):

```bash
chmod +x OKerberang
./OKerberang
```

**From source:**

```bash
git clone https://github.com/owlsecx/OKerberang.git
cd OKerberang
go build -o OKerberang .
./OKerberang
# or install it into your Go bin directory:
go install github.com/owlsecx/OKerberang@latest
```

---

## 🚀 Usage

```bash
# interactive menu
okerberang

# analyse captured material, SARIF out
okerberang --input data.txt --format sarif --output out.sarif

# synthetic walkthrough
okerberang --demo

# the built-in reference catalog (etypes, hashcat modes, ATT&CK)
okerberang --catalog
```

Run `OKerberang` with no flags for the interactive menu. `--help` lists every flag.

---

## 🗂️ Project layout

```
main.go      flags, entry point and usage
ui.go        colours, banner, prompts and tables
report.go    finding model, grading, histograms and txt/md/json/csv/sarif export
kerberos.go  AS-REP / Kerberoast classification, SPNs, etype mapping and hashcat modes
ldif.go      LDIF / CSV parsing and directory summary
sid.go       SID / RID parsing and privileged-RID lookup
graph.go     a small graph for reachability hints
mitre.go     ATT&CK (T1558 family) reference, Kerberos notes and tallies
howto.go     reference catalog, demo result, detection guidance and how-to
util.go      encoders, hashing, regex and parsing helpers
tui.go       interactive menu and actions
help.go      in-app help pages
selftest.go  built-in self-tests
```

---

## 🔍 Transparency

OKerberang is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OKerberang/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OKerberang is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).

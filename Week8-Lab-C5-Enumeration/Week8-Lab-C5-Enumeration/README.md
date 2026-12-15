# Week 8 Lab — C5 Enumeration

**Course:** IKB21403 Vulnerability Analysis
**Chapter 5 — Enumeration**

| | |
|---|---|
| **Name** | MUHAMMAD IRFAN IZZATY BIN MANSOR |
| **Group** | L01-B03 |
| **Student ID** | 52215226193 |

---

## Overview

This repository documents a hands-on enumeration lab performed against a
deliberately vulnerable target. The objective was to complete a minimum of
10 enumeration challenges, produce technical evidence (screenshots) for each,
and interpret the findings in terms of security risk and mitigation.

All **30 challenges** across Sections A, B and C were attempted, and the
final CTF checklist reached **13/13 categories**.

> ⚠️ **Disclaimer:** All activity was carried out in an isolated virtual lab
> against machines I own. Metasploitable 2 is intentionally vulnerable and must
> never be exposed to an untrusted network.

---

## Lab Environment

| Machine | Role | IP Address |
|---|---|---|
| Metasploitable 2 | **Victim** | `10.0.2.3` |
| Kali Linux | Attacker (Linux) | `10.0.2.4` |
| Windows 10 | Attacker (Windows) | `10.0.2.15` |

- **Virtualisation:** Oracle VirtualBox
- **Networking:** VirtualBox **NAT Network** (all three VMs on the same
  `10.0.2.0/24` segment so they can reach each other)
- Four services absent from Metasploitable (SNMP, LDAP, IKE/VPN, NTP) were
  stood up as controlled **demonstration targets** so the corresponding CTF
  categories could be evidenced — each is clearly labelled as such.

See **[00-setup.md](00-setup.md)** for the environment build.

---

## Report Index

| Section | Challenges | Link |
|---|---|---|
| Setup | VM build, networking, IP addressing | [00-setup.md](00-setup.md) |
| **Section A — Basic** | Challenges 1–10 | [01-section-a.md](01-section-a.md) |
| **Section B — Intermediate** | Challenges 11–20 | [02-section-b.md](02-section-b.md) |
| **Section C — Advanced** | Challenges 21–30 | [03-section-c.md](03-section-c.md) |

---

## Final CTF Summary (Challenge 30) — 13/13

| # | Category | Result | Evidence |
|---|---|---|---|
| 1 | OS: Linux (Ubuntu/Debian) | ✅ Linux 2.6.24 | C5, C17, C24, C27 |
| 2 | Dozens of open ports | ✅ 23 open ports | C2, C16 |
| 3 | SMB guest/null login | ✅ Null session + `tmp` share | C11, C12 |
| 4 | SNMP public string | ✅ (demo on Win10) | C4, C14, C30-cat4 |
| 5 | DNS zone transfer | ✅ On zonetransfer.me | C15 |
| 6 | LDAP anonymous bind | ✅ (demo OpenLDAP) | C6, C21, C30-cat6 |
| 7 | NFS export | ✅ `/ *` whole filesystem | C13, C19 |
| 8 | SMTP VRFY valid users | ✅ root, msfadmin | C7, C29 |
| 9 | IKE scan / VPN | ✅ (demo strongSwan) | C25, C30-cat9 |
| 10 | IPv6 responding | ✅ fe80:: + 4 services | C27 |
| 11 | NTP upstream servers | ✅ (demo NTP server) | C28, C30-cat11 |
| 12 | Service versions / backdoors | ✅ vsftpd 2.3.4, bindshell 1524 | C9, C16 |
| 13 | Anonymous FTP + RPC services | ✅ | C10, C19 |

### Risk Highlights

- 🔴 **Critical:** root bindshell on port 1524 (instant root, no password);
  NFS `/ *` full-filesystem export; vsftpd 2.3.4 backdoor (CVE-2011-2523)
- 🟠 **High:** Samba 3.0.20 (CVE-2007-2447); SMB null sessions; SMTP VRFY
  user enumeration
- 🟡 **Medium:** anonymous FTP; telnet / r-services (plaintext); outdated
  service versions; DNS cache snooping

**Conclusion:** the target is a severely outdated, unhardened Linux server
(kernel 2.6.24, services from ~2008) with multiple independent paths to full
remote compromise.

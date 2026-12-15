# Section B — Intermediate Enumeration (Challenges 11–20)

[← Back to README](README.md) | Target `<IP>` = `10.0.2.3`

---

## Challenge 11 — SMB NSE Enumeration

**Attacker:** Kali · **Commands:**
`sudo nmap --script smb-os-discovery -p445 10.0.2.3` ;
`sudo nmap --script smb-enum-users -p139,445 10.0.2.3`

**OS discovery:**
![smb-os-discovery](screenshots/section-b/C11_part_1_smb_os_discovery.png)

**User enumeration:**
![smb-enum-users](screenshots/section-b/C11_part_2_smb_enum_users.png)

**Result:** OS = **Unix (Samba 3.0.20-Debian)**, computer name `metasploitable`,
domain `localdomain`. The user list (backup, bin, daemon, ftp, gnats, irc,
list, mail, msfadmin, root…) was obtained through an SMB **null session** with
each account's RID. **Samba 3.0.20** is vulnerable to CVE-2007-2447 (remote
command execution). This confirms the `root`/`msfadmin` users from Challenge 7.

**Risk:** high — RCE-vulnerable Samba + null-session user disclosure.
**Mitigation:** upgrade Samba; `restrict anonymous = 2`; block 139/445.

---

## Challenge 12 — Enum4linux

**Attacker:** Kali · **Command:** `enum4linux -a 10.0.2.3 | tee enum4linux.txt`

> **Note:** the first run showed `Can't get OS info with smbclient` because
> modern Samba clients disable SMBv1 by default while the target only speaks
> SMBv1. Fixed by setting `client min protocol = NT1` in `/etc/samba/smb.conf`.
> The fact that the target is **SMBv1-only** is itself a weakness (the protocol
> exploited by WannaCry/EternalBlue).

**Target info:**
![target info](screenshots/section-b/C12_cmd_target_info.png)

**Workgroup + session check (null session allowed):**
![workgroup session](screenshots/section-b/C12_workgroup_session_check.png)

**OS information (Samba 3.0.20):**
![os info](screenshots/section-b/C12_OS_info.png)

**User list:**
![users](screenshots/section-b/C12_Users_list.png)

**Share enumeration (`tmp`, `opt`, `IPC$`, `ADMIN$`, `print$`):**
![shares](screenshots/section-b/C12_shares.png)

**Password policy (min length 5, no complexity, no lockout):**
![password policy](screenshots/section-b/C12_password_policy.png)

**Groups:**
![groups](screenshots/section-b/C12_Groups.png)

**RID cycling (Administrator=500, Domain Admins=512, users/groups):**
![rid cycling](screenshots/section-b/C12_RID_cycling.png)

**Result:** enum4linux confirmed a **null session** (`username '', password ''`),
dumped the full user list, enumerated shares, and revealed a weak password
policy (minimum length 5, no complexity flags, no lockout threshold → brute
force possible). The standard group queries returned nothing, but **RID cycling**
still resolved SIDs to group/user names — showing that blocking one method is
insufficient when another works.

**Risk:** high — comprehensive unauthenticated information disclosure.
**Mitigation:** disable null sessions; enforce a strong password/lockout policy;
restrict SMB.

---

## Challenge 13 — NFS Exports

**Attacker:** Kali · **Command:** `showmount -e 10.0.2.3`

![NFS exports](screenshots/section-b/C13_nfs_showmount.png)

**Result:** **`/ *`** — the **entire root filesystem** is exported to **any
host**. This is a critical misconfiguration: an attacker could
`mount -t nfs 10.0.2.3:/ /mnt` and read `/etc/passwd`, `/etc/shadow`, or write
an SSH key into `/root/.ssh/authorized_keys`. Links to the `mountd`/`nfs`
services in Challenge 19.

**Risk:** 🔴 critical — full filesystem exposure → potential full compromise.
**Mitigation:** export specific folders to specific IPs; use `ro` + `root_squash`;
block ports 111/2049; prefer NFSv4 + Kerberos.

---

## Challenge 14 — SNMP NSE

**Attacker:** Kali · **Commands:**
`sudo nmap -sU -p161 --script=snmp-sysdescr 10.0.2.3` ;
`sudo nmap -sU -p161 --script=snmp-processes 10.0.2.3`

![SNMP NSE](screenshots/section-b/C14_snmp_nse.png)

**Result:** both show `161/udp closed snmp` with no script output — NSE scripts
only run against open ports. This **confirms Challenge 4** with a second tool.
If open, `snmp-sysdescr` would reveal the OS/kernel and `snmp-processes` the
running processes with PIDs.

**Mitigation:** disable SNMP if unused; SNMPv3 with authentication/encryption.

---

## Challenge 15 — DNS Zone Transfer

**Attacker:** Kali · **Target:** `zonetransfer.me` (a domain published by
DigiNinja specifically for practising AXFR)

**Name servers:**
![ns](screenshots/section-b/C15_p1_ns.png)

**`dig axfr zonetransfer.me @nsztm1.digi.ninja` — full zone dumped:**
![axfr](screenshots/section-b/C15_p2_axfr_zonetransfer.png)

**`dnsrecon -d zonetransfer.me -t axfr`:**
![dnsrecon](screenshots/section-b/C15_p3_dnsrecon.png)

**Secure server for contrast — `dig axfr google.com @ns1.google.com`:**
![google failed](screenshots/section-b/C15_p4_google_failed.png)

**Result:** the misconfigured `zonetransfer.me` server returned its **entire
zone** (A, MX, TXT, SRV, CNAME, HINFO, PTR, internal hostnames), while
`google.com` returned **`Transfer failed`**. AXFR is meant only for secondary
DNS sync; if anyone can request it, an attacker gets a complete network map.

**Risk:** high — complete DNS infrastructure disclosure.
**Mitigation:** `allow-transfer` restricted to secondary NS IPs; use TSIG keys.

---

## Challenge 16 — Version Detection

**Attacker:** Kali · **Command:** `sudo nmap -sV 10.0.2.3`

![version detection](screenshots/section-b/C16_version_detection.png)

**Result:** 23 open ports with versions. Key findings:

| Port | Version | Note |
|---|---|---|
| 21 | vsftpd 2.3.4 | 🔴 Backdoor (CVE-2011-2523) |
| 22 | OpenSSH 4.7p1 | Outdated (2008) |
| 53 | ISC BIND 9.4.2 | CVE-2008-1447 |
| 80 | Apache 2.2.8 DAV/2 | Outdated |
| 139/445 | Samba 3.X–4.X | CVE-2007-2447 |
| **1524** | **Metasploitable root shell** | 🔴🔴 open root shell, no password |
| 2121 | ProFTPD 1.3.1 | Corrects C2's "ccproxy-ftp" guess |
| 3306 | MySQL 5.0.51a | Exposed DB |
| 5432 | PostgreSQL 8.3 | Exposed DB |
| 6667 | UnrealIRCd | Backdoored build (CVE-2010-2075) |
| 8180 | Apache Tomcat/Coyote 1.1 | Default creds common |

**Analysis:** almost every service is from ~2008 and unpatched. At least four
have backdoors/RCE flaws, and **port 1524 is an open root shell**. Version
detection turns a port list into a list of searchable vulnerabilities.

**Risk:** 🔴 critical. **Mitigation:** patch/upgrade; remove unneeded services;
firewall databases; hide banners.

---

## Challenge 17 — OS Detection

**Attacker:** Kali · **Commands:** `sudo nmap -O 10.0.2.3` ; `sudo nmap -O --osscan-guess 10.0.2.3`

**`nmap -O`:**
![os detection](screenshots/section-b/C17_p1_os_detection.png)

**`--osscan-guess`:**
![osscan guess](screenshots/section-b/C17_p2_osscan_guess.png)

**Result:** `Running: Linux 2.6.X`, `OS details: Linux 2.6.9 – 2.6.33`,
`Network Distance: 1 hop`. Matches Challenge 5 (TTL 64); the real kernel is
2.6.24. Nmap analyses many TCP/IP stack behaviours together, so it is more
accurate than TTL alone.

**Mitigation:** OS fingerprint values can be altered to mislead attackers.

---

## Challenge 18 — Finger Enumeration

**Attacker:** Kali · **Commands:** `nmap -p79 10.0.2.3` ; `finger @10.0.2.3` ; `finger root@10.0.2.3`

![finger](screenshots/section-b/C18_finger.png)

**Result:** `79/tcp closed finger` and `Connection refused` — the finger
service is **disabled** (matches the lab's "service-disabled" outcome). If
enabled it would reveal logged-in users, login times and home directories.
Usernames were already obtained via SMTP VRFY (C7) and SMB (C11/C12) anyway.

**Mitigation:** keep finger disabled (obsolete); block TCP 79.

---

## Challenge 19 — RPC Info

**Attacker:** Kali · **Command:** `rpcinfo -p 10.0.2.3`

![rpcinfo](screenshots/section-b/C19_rpcinfo.png)

**Result:** the portmapper (111) listed all RPC services without authentication:
**portmapper, status, nfs (v2/3/4 on 2049), nlockmgr, mountd**. Many use random
high ports that a normal scan could miss. Confirms the NFS export from
Challenge 13 (`mountd` answered `showmount`, `nfs` serves the files). NFSv2/v3
have no real user authentication.

**Risk:** high — exposed RPC services simplify NFS attacks.
**Mitigation:** block 111 and NFS/RPC ports; disable rpcbind/NFS if unused;
NFSv4 + Kerberos.

---

## Challenge 20 — DNSSEC Enumeration

**Attacker:** Kali · **Command:** `dig +dnssec thisdoesnotexist123.iana.org`

![dnssec](screenshots/section-b/C20_dnssec.png)

**Result:** an `NXDOMAIN` with **NSEC3** records. Names appear only as SHA-1
hashes (e.g. `0bhhog6mbv3...`), so direct **zone walking is prevented**. The
`ad` flag shows the response passed DNSSEC validation. iana.org uses NSEC3 with
0 iterations and no salt (RFC 9276 best practice).

- **NSEC** links to the next *real* name → the whole zone can be "walked".
- **NSEC3** hashes names → only hashes are revealed.

**Risk:** medium for zones using plain NSEC with private hostnames; low for NSEC3.
**Mitigation:** use NSEC3 (or online signing / "white lies"); keep private hosts
in an internal zone.

---

[← Section A](01-section-a.md) | [Back to README](README.md) | [Next: Section C →](03-section-c.md)

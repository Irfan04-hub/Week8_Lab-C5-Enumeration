# Section A — Basic Enumeration (Challenges 1–10)

[← Back to README](README.md) | Target `<IP>` = `10.0.2.3`

---

## Challenge 1 — NetBIOS Enumeration

**Attacker:** Windows 10 · **Command:** `nbtstat -A 10.0.2.3`

![NetBIOS enumeration](screenshots/section-a/C1_nbtstat.png)

**Result:** the NetBIOS name table was returned without any credentials.

| Name | Code | Meaning |
|---|---|---|
| METASPLOITABLE | `<00>` UNIQUE | Hostname |
| METASPLOITABLE | `<03>` UNIQUE | Messenger service |
| METASPLOITABLE | `<20>` UNIQUE | **File server service (SMB/Samba enabled)** |
| `..__MSBROWSE__.` | `<01>` GROUP | Master browser |
| WORKGROUP | `<00>` GROUP | Workgroup name |
| WORKGROUP | `<1D>` / `<1E>` | Master browser / browser elections |

The `00-00-00-00-00-00` MAC indicates Samba on Linux (no real MAC reported via
NetBIOS). The `<20>` entry points to SMB enumeration (Challenges 11–12).

**Risk:** hostname, workgroup and running services leak without authentication.
**Mitigation:** disable NetBIOS over TCP/IP; block UDP 137–138 and TCP 139.

---

## Challenge 2 — Fast Nmap Scan

**Attacker:** Windows (CMD + Zenmap) · **Command:** `nmap -F 10.0.2.3`

**CMD:**
![nmap -F CMD](screenshots/section-a/C2_scan_using_command.png)

**Zenmap GUI** (Quick scan profile adds `-T4` aggressive timing):
![nmap Zenmap](screenshots/section-a/C2_scan_using_zenmap_gui.png)

**Result:** 18 open ports of the top 100, including 21 ftp, 22 ssh, 23 telnet,
25 smtp, 53 domain, 80 http, 111 rpcbind, 139/445 SMB, 513/514 r-services,
2049 nfs, 2121 ftp, 3306 mysql, 5432 postgresql, 5900 vnc, 6000 X11, 8009 ajp13.

`-F` scans only the 100 most common ports (fast). The large attack surface,
including plaintext protocols (telnet, r-services) and exposed databases, shows
an unhardened host. Note: service names here are **guesses from the port number**
— confirmed later with `-sV` (Challenge 16).

**Risk:** every open port is a potential entry point.
**Mitigation:** disable unused services; firewall the rest.

---

## Challenge 3 — DNS Records

**Attacker:** Windows (`nslookup`) + Kali (`dig`) · **Domain:** google.com (public)

**Windows `nslookup` (A, AAAA, MX, NS):**
![nslookup](screenshots/section-a/C3_windows_nslookup.png)

**Kali `dig ANY` + `dig MX`:**
![dig any mx](screenshots/section-a/C3_dig_any_mx.png)

**Kali `dig AAAA`:**
![dig aaaa](screenshots/section-a/C3_AAAA.png)

**Result / interpretation:**

| Record | Meaning | Value |
|---|---|---|
| A | IPv4 | 173.194.41.100–139 (6 addresses — load balancing) |
| AAAA | IPv6 | 2404:6800:4001:804::200e |
| MX | Mail server | smtp.google.com (pref 10) |
| NS | Name servers | ns1–ns4.google.com |

`dig ANY` returned **`status: NOTIMP`** — modern servers block ANY queries
(RFC 8482) to prevent reconnaissance and DNS amplification DDoS, so each record
type must be queried individually.

**Risk:** public DNS reveals mail servers, name servers and IP ranges.
**Mitigation:** publish only necessary records; limit ANY queries; block zone
transfers (Challenge 15).

---

## Challenge 4 — SNMPwalk

**Attacker:** Kali · **Commands:** `sudo nmap -sU -p161 10.0.2.3` ; `snmpwalk -v1 -c public 10.0.2.3`

![SNMP](screenshots/section-a/C4_snmp.png)

**Result:** `161/udp closed snmp` and `Timeout: No Response`. SNMP is **not
running**, so nothing leaked. A *closed* port (host replied "nothing here")
differs from a *filtered* one (firewall dropped the probe).

If SNMP were open with the `public` string it would leak sysName, sysDescr
(OS/kernel), interfaces, uptime and processes. *(Demonstrated on Windows in
Challenge 30 — Category 4.)*

**Mitigation:** disable SNMP if unused; otherwise use SNMPv3 and change default
community strings.

---

## Challenge 5 — TTL OS Fingerprinting

**Attacker:** Windows · **Command:** `ping 10.0.2.3`

![TTL ping](screenshots/section-a/C5_ttl.png)

**Result:** `TTL=64` in every reply → **Linux/Unix**.

| TTL | OS |
|---|---|
| **64** | **Linux/Unix** ← matches |
| 128 | Windows |
| 255 | Cisco/BSD |

Attacker and target share the network (0 hops) so the TTL arrives unchanged.
TTL is only a rough guess (can't distinguish Linux from macOS, or give version);
`nmap -O` (Challenge 17) is more accurate.

**Mitigation:** block ICMP echo from untrusted networks, or change default TTL.

---

## Challenge 6 — Anonymous LDAP Query

**Attacker:** Kali · **Commands:** `nmap -p389 10.0.2.3` ; `ldapsearch -x -H ldap://10.0.2.3 -b "dc=example,dc=com"`

![LDAP](screenshots/section-a/C6_ldap.png)

**Result:** `389/tcp closed ldap` and `Can't contact LDAP server (-1)`. No LDAP
service, so anonymous bind is impossible. Error `-1` is a connection failure
(not an auth failure like `49`).

If anonymous bind were allowed it would leak users, CNs, descriptions and group
memberships. *(Demonstrated with OpenLDAP in Challenge 30 — Category 6.)*

**Mitigation:** disable anonymous binds; require LDAPS (636); restrict port 389.

---

## Challenge 7 — SMTP VRFY / EXPN

**Attacker:** Kali · **Command:** `nc 10.0.2.3 25`

![SMTP VRFY](screenshots/section-a/C7_smtp_vrfy.png)

**Result:**

| Command | Response | Meaning |
|---|---|---|
| banner | `220 metasploitable.localdomain ESMTP Postfix (Ubuntu)` | Leaks software + OS |
| `VRFY root` | `252 2.0.0 root` | ✅ User exists |
| `VRFY msfadmin` | `252 2.0.0 msfadmin` | ✅ User exists |
| `VRFY fakeuser123` | `550 ... User unknown` | ❌ Invalid |
| `EXPN admin` | `502 ... command not recognized` | EXPN disabled |

The **different responses** for valid vs invalid users confirm accounts without
credentials — a weak server. EXPN being disabled is the one secure part.

**Risk:** confirmed usernames feed brute-force attacks (SSH/telnet are open).
**Mitigation:** `disable_vrfy_command = yes` in Postfix; hide the OS banner.

---

## Challenge 8 — NTP Enumeration

**Attacker:** Kali · **Commands:** `ntpq -p 10.0.2.3` ; `sudo nmap -sU -p123 --script ntp-info 10.0.2.3`

![NTP](screenshots/section-a/C8_ntp.png)

**Result:** `***Socket error; probably ntpd is not running` and `123/udp closed
ntp`. NTP is **not running**. On a real server, `ntpq -p` would reveal upstream
time peers, stratum levels and reachability. *(Demonstrated in Challenge 30 —
Category 11.)*

**Mitigation:** disable NTP if unused; restrict queries; disable `monlist`.

---

## Challenge 9 — FTP Banner

**Attacker:** Kali · **Command:** `nc 10.0.2.3 21`

![FTP banner](screenshots/section-a/C9_ftp_banner.png)

**Result:** **`220 (vsFTPd 2.3.4)`** — banner grabbing reveals the exact
software and version without login. **vsFTPd 2.3.4 is the backdoored version
(CVE-2011-2523):** a username ending in `:)` opens a root shell on port 6200.
(Identified only — not exploited, as this is an enumeration lab.)

**Risk:** high — banner points directly to a known critical backdoor.
**Mitigation:** upgrade vsFTPd; hide the banner (`ftpd_banner=`); use SFTP/FTPS.

---

## Challenge 10 — Anonymous FTP Login

**Attacker:** Kali · **Command:** `ftp 10.0.2.3` (user `anonymous`, empty password)

![Anonymous FTP](screenshots/section-a/C10_anon_ftp.png)

**Result:** **`230 Login successful`** — anonymous login is allowed. The root
directory (`/`) was empty, so no files were exposed *in this case*, but the
misconfiguration means anything later placed there is immediately public.
vsFTPd confines anonymous users to a chroot jail, so `/` is the FTP root, not
the system root.

**Risk:** medium — unauthenticated access to an outdated, backdoored service.
**Mitigation:** `anonymous_enable=NO`; require accounts; move to SFTP/FTPS.

---

[← Back to README](README.md) | [Next: Section B →](02-section-b.md)

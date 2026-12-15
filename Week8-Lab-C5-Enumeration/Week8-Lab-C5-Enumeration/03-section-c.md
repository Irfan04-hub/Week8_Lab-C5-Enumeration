# Section C — Advanced Enumeration (Challenges 21–30)

[← Back to README](README.md) | Target `<IP>` = `10.0.2.3`, Kali = `10.0.2.4`, Windows = `10.0.2.15`

> Several Section C challenges require services that stock Metasploitable 2 does
> not run (Active Directory/LDAP, IPsec VPN, NTP). For those, a controlled
> **demonstration server** was configured on Kali (clearly labelled) so the
> technique and the CTF category could be evidenced.

---

## Challenge 21 — Windapsearch LDAP

**Attacker:** Kali · **Command:**
`python3 windapsearch.py -d localdomain --dc-ip 10.0.2.3 -u "" -p "" --groups`

**Usage / options:**
![windapsearch help](screenshots/section-c/C21_p1_windapsearch_help.png)

**Run against the target:**
![windapsearch run](screenshots/section-c/C21_p2_windapsearch_run.png)

**Result:** `Can't contact LDAP server` — windapsearch needs an Active Directory
Domain Controller on port 389, which this lab has none of (Metasploitable is a
standalone Linux server; port 389 is closed — Challenge 6). On a real AD it
would list privileged groups (Domain Admins, Enterprise Admins, Schema Admins)
and their members, showing attackers which accounts to target.

**Mitigation:** block anonymous LDAP binds; require LDAPS; keep privileged
group membership small.

---

## Challenge 22 — Correlation Table

**Attacker:** Kali. Users confirmed across **three independent sources**:

**Source — SMTP VRFY:**
![smtp source](screenshots/section-c/C22_source_1_smtp_vrfy.png)

**Source — NFS `/etc/passwd` + `/etc/group` (read via the `/ *` export):**
![nfs source](screenshots/section-c/C22_source_2_nfs.png)

(Third source — SMB, from Challenges 11–12.)

| Username | SMB | SMTP VRFY | NFS passwd/group | Notes |
|---|---|---|---|---|
| root | ✅ RID 1000 | ✅ 252 | ✅ UID 0 | Superuser |
| msfadmin | ✅ | ✅ 252 | ✅ UID 1000 | **In `admin` group → sudo/root** |
| user | ✅ | ✅ 252 | ✅ UID 1001 | "just a user" |
| service | ✅ | ✅ 252 | ✅ UID 1002 | Service account |
| postgres | ✅ | ✅ 252 | ✅ | DB service account |

**Analysis:** users confirmed by several independent services are
high-confidence targets. The NFS `/etc/group` read shows **msfadmin belongs to
the `admin` group** (gid 112) — cracking its password yields root via sudo.
(LDAP and SNMP were unavailable on this target, so SMB, SMTP and NFS provided
the 3+ sources.)

---

## Challenge 23 — DNS Cache Snooping

**Attacker:** Kali · **Target DNS:** `10.0.2.3` (BIND 9.4.2)

**Part 1 — `dig example.com @10.0.2.3 +norecurse` (already cached, TTL 140):**
![cached](screenshots/section-c/C23_p1_cached.png)

**Part 2 — recursive query refreshes cache (TTL 136):**
![recursive](screenshots/section-c/C23_p2_recursive.png)

**Part 3 — `+norecurse` again (still cached, TTL 130):**
![norecurse](screenshots/section-c/C23_p3_norecurse.png)

**Result:** the **decreasing TTL (140 → 136 → 130)** and the `ra` flag **without
`aa`** prove the answer came from the server's cache. `+norecurse` (RD off) tells
the server to answer only from what it already knows — a returned answer means
someone recently resolved that domain through this server.

**Snooping logic:** probing a list of domains (banks, webmail, update servers)
reveals user behaviour and installed software without touching the users.

**Risk:** medium — information leakage about user activity.
**Mitigation:** restrict recursion/cache access to trusted clients
(`allow-recursion` / `allow-query-cache`).

---

## Challenge 24 — Wireshark OS Detection (passive)

**Attacker:** Kali. Captured the target's SYN/ACK while connecting with
`nc -zv 10.0.2.3 80`; filter `ip.src==10.0.2.3 && tcp.flags.syn==1 && tcp.flags.ack==1`.

![wireshark](screenshots/section-c/C24_wireshark.png)

**Result:** the captured SYN/ACK (`80 → 47276 [SYN, ACK] Win=5792`) shows:

| Field | Value | Indicator |
|---|---|---|
| TTL | 64 | Linux/Unix |
| TCP Window | 5792 | Linux 2.6 kernel |

This is **passive** fingerprinting — only normal traffic is read, nothing
unusual is sent, so it is undetectable (unlike active `nmap -O`). Three methods
(TTL, nmap -O, passive capture) now agree on Linux 2.6.

**Mitigation:** fingerprint values can be altered; network segmentation limits
who can sniff.

---

## Challenge 25 — IKE Scan (VPN Fingerprinting) — on target

**Attacker:** Kali · **Commands:** `sudo nmap -sU -p500 10.0.2.3` ; `sudo ike-scan 10.0.2.3` ; `sudo ike-scan -A 10.0.2.3`

![ike-scan target](screenshots/section-c/C25_ike_scan.png)

**Result:** `500/udp closed isakmp` and `0 returned handshake` — **no IPsec VPN**
on the target. On a real gateway, ike-scan would reveal the authentication type
(PSK/RSA), hash (SHA1/SHA256) and encryption (AES128/256). IKEv1 **Aggressive
Mode + PSK** is dangerous (the PSK hash can be captured and cracked offline with
`psk-crack`). *(A live gateway is fingerprinted in Challenge 30 — Category 9.)*

**Mitigation:** disable Aggressive Mode; use certificates not PSK; strong algos.

---

## Challenge 26 — Full Enumeration Profile

**Attacker:** Kali · extra command `dig @10.0.2.3 version.bind chaos txt`

![version.bind](screenshots/section-c/C26_version_bind.png)

**Result:** `version.bind. CH TXT "9.4.2"` — the CHAOS query leaked the BIND
version (**9.4.2**), confirming Challenge 16. This is one component of the full
profile below.

| # | Section | Finding | From |
|---|---|---|---|
| 1 | Open ports | 23 open TCP ports | C2, C16 |
| 2 | OS fingerprint | Linux 2.6.24 | C5, C17, C24 |
| 3 | Service versions | vsftpd 2.3.4, Samba 3.0.20, BIND 9.4.2, bindshell 1524 | C16 |
| 4 | SMB users/shares | null session; users; tmp/opt/IPC$/ADMIN$ | C11, C12 |
| 5 | DNS architecture | BIND 9.4.2; cache snooping; zone-transfer tests | C3, C15, C20, C23 |
| 6 | LDAP | none (389 closed) | C6, C21 |
| 7 | NFS exports | `/ *` to any host | C13 |
| 8 | SNMP | none on target (161 closed) | C4, C14 |
| 9 | NTP topology | none on target (123 closed) | C8, C28 |
| 10 | RPC services | portmapper, status, nfs, nlockmgr, mountd | C19 |

**Mitigation:** hide the BIND version (`version "not disclosed";`).

---

## Challenge 27 — IPv6 Discovery

**Attacker:** Kali · **Target IPv6:** `fe80::a00:27ff:fee5:85ea`

![ipv6](screenshots/section-c/C27_ipv6.png)

**Result:**
- **Discovery:** `ping -6 ff02::1%eth0` (all-nodes multicast) + `atk6-alive6 eth0`
  found the target's link-local address.
- **`nmap -6 -O`:** Linux 2.6.18–2.6.34.
- **`nmap -6 -sV`:** only **4 open ports** over IPv6 — ssh (22), domain (53),
  ftp/ProFTPD (2121), postgresql (5432) — versus **23 on IPv4**.

**Analysis:** most legacy services listen on IPv4 only, but administrators often
firewall IPv4 and forget IPv6, so IPv6-reachable services can bypass IPv4 rules.

**Mitigation:** apply the same firewall policy to IPv6 (`ip6tables`); disable
IPv6 where unused.

---

## Challenge 28 — NTP Trace — on target

**Attacker:** Kali · **Commands:** `ntptrace 10.0.2.3` ; `ntpq -c rv 10.0.2.3` ; `sudo nmap -sU -p123 --script ntp-info 10.0.2.3`

![ntp trace](screenshots/section-c/C28_ntp_trace.png)

**Result:** `Socket error; probably ntpd is not running` and `123/udp closed ntp`
— no NTP on the target (matches Challenge 8). `ntptrace` follows the chain of
time servers upward (stratum 3 → 2 → stratum-1 reference clock), revealing
internal time servers and upstream providers. *(Demonstrated live in Challenge
30 — Category 11.)*

**Mitigation:** restrict queries; disable `monlist`; current NTP version.

---

## Challenge 29 — SMTP Enumeration via Nmap

**Attacker:** Kali · **Commands:**
`sudo nmap -p25 --script=smtp-enum-users 10.0.2.3` ;
`sudo nmap -p25 --script=smtp-open-relay 10.0.2.3`

![smtp nmap](screenshots/section-c/C29_smtp_nmap.png)

**Result:**
- `smtp-enum-users` (default RCPT method) was inconclusive on this Postfix
  server; VRFY-based enumeration already worked manually in Challenge 7.
- `smtp-open-relay`: **`Server doesn't seem to be an open relay, all tests
  failed`** ✅ — the server will **not** forward mail for outsiders (good; an
  open relay enables spam/phishing).

**Summary:** vulnerable to user enumeration (VRFY) but **not** an open relay.
This automates Challenge 7.

**Mitigation:** disable VRFY; require SASL auth for relaying; restrict port 25.

---

## Challenge 30 — Final CTF Enumeration

The final checklist reached **13/13 categories**. The four services absent from
Metasploitable were evidenced on controlled demonstration servers below. The
full category table is in the [README](README.md#final-ctf-summary-challenge-30--1313).

### Category 4 — SNMP (demo on Windows 10, `10.0.2.15`)

SNMP was enabled on the Windows VM with the default `public` community string.

**System info via `snmpwalk -v1 -c public 10.0.2.15 1.3.6.1.2.1.1`:**
![snmp system](screenshots/section-c/C30_cat4_snmp_p1.png)

**Extended walk (interfaces, hex-string descriptions):**
![snmp full](screenshots/section-c/C30_cat4_snmp_p2.png)

**Result:** the `public` string leaked the OS (Windows 10, build 18363),
hostname (`Win10`), uptime, vendor (Microsoft) and the full network interface
list — all without authentication. **Risk:** high — SNMPv1 sends the community
string in plaintext and `public` is the factory default.
**Mitigation:** SNMPv3; change/remove default strings; restrict UDP 161.

### Category 6 — LDAP Anonymous Bind (demo OpenLDAP on Kali)

An OpenLDAP server (`dc=example,dc=com`) with one sample user was queried
anonymously: `ldapsearch -x -H ldap://10.0.2.4 -b "dc=example,dc=com"`.

![ldap anonymous](screenshots/section-c/C30_cat6_ldap.png)

**Result:** `result: 0 Success` with **no credentials** — the directory was
dumped, including user `jsmith` (cn, mail) and a **cleartext password in the
`description` field** (`Temp password is Welcome123`). **Risk:** 🔴 high —
unauthenticated disclosure of users and secrets.
**Mitigation:** disable anonymous binds; never store secrets in attributes;
enforce LDAPS.

### Category 9 — IKE / VPN Fingerprinting (demo strongSwan on Kali)

A strongSwan IKE responder was fingerprinted. `--sport=0` was needed because the
scanner and responder share one host (charon already binds UDP 500).

![ike demo](screenshots/section-c/C30_cat9_ike.png)

**Result:** the responder was detected on **UDP 500/4500** and fingerprinted:
- `ike-scan -M --sport=0` (IKEv1) → **`INVALID_MAJOR_VERSION`** (rejects IKEv1)
- `ike-scan --ikev2 -M --sport=0` → **`NO_PROPOSAL_CHOSEN`** (accepts IKEv2,
  enforces a crypto policy)

Detecting a live VPN endpoint and its IKE version policy *is* VPN
fingerprinting. This gateway enforces IKEv2-only — a hardened configuration.
**Mitigation:** require IKEv2; disable Aggressive Mode; certificates over PSK.

### Category 11 — NTP Upstream Enumeration (demo NTP server on Kali)

An NTP server synced to the public pool was enumerated with `ntpq -p 10.0.2.4`.

![ntp demo](screenshots/section-c/C30_cat11_ntp.png)

**Result:** the peer table exposed the **upstream NTP servers** and their
stratum levels — selected source (`*`) `mx.nnt25.io.vn` (stratum 2), candidates
(`+`) `time.unisza.edu.my` (stratum 3) and `47.254.196.78` (stratum 2). This
maps part of the infrastructure. **Risk:** medium — topology disclosure (higher
if `monlist` is open). **Mitigation:** `restrict default noquery`; disable
`monlist`.

---

[← Section B](02-section-b.md) | [Back to README](README.md)

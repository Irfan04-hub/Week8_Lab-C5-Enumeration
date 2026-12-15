# Setup — Attacker & Victim Machines

[← Back to README](README.md)

## Architecture

| Machine | Role | IP Address | OS |
|---|---|---|---|
| Metasploitable 2 | **Victim** | `10.0.2.3` | Linux 2.6.24 (Ubuntu 8.04) |
| Kali Linux | Attacker (Linux) | `10.0.2.4` | Kali Rolling |
| Windows 10 | Attacker (Windows) | `10.0.2.15` | Windows 10 (build 18363) |

Both Windows and Linux were used as attackers, because some enumeration
commands (e.g. `nbtstat`, `nslookup`) are native to Windows while others
(`dig`, `snmpwalk`, `ldapsearch`, `ike-scan`) are Linux tools.

## Networking

All three VMs were attached to a VirtualBox **NAT Network** (`10.0.2.0/24`).
This is different from plain *NAT*: on plain NAT every VM receives the same
address (`10.0.2.15`) and the VMs are isolated from each other, so a NAT
Network is required for the attacker machines to reach the victim.

## IP Verification

**Metasploitable 2 — `ifconfig` (eth0 → `10.0.2.3`)**

![Metasploitable IP](screenshots/setup/metasploitable_ip.png)

**Kali — `ip a` (eth0 → `10.0.2.4`)**

![Kali IP](screenshots/setup/kali_ip.png)

**Windows 10 — `ipconfig` (IPv4 → `10.0.2.15`, gateway `10.0.2.1` = NAT Network)**

![Windows IP](screenshots/setup/win10_ip.png)

## Tools installed on Kali

```bash
sudo apt update
sudo apt install -y dnsutils snmp ldap-utils ntpsec netcat-traditional ftp \
                    enum4linux nfs-common rpcbind finger dnsrecon ike-scan \
                    wireshark slapd strongswan strongswan-starter
```

Zenmap (the Nmap GUI) and Nmap/ncat were installed on Windows via the Nmap
Windows installer.

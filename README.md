# AD Hardener v2.1.0
**Code by Taidor Lam**

An enterprise Active Directory defensive auditing, OSINT reconnaissance, and hardening suite for Linux and Windows CLI, featuring 15 interactive audit modules (`[0]` through `[15]`), a two-table HTML/JSON executive compliance scorecard, and automated PowerShell (`.ps1`) remediation script generation.

---

## Features & Audit Modules (`[0]` – `[15]`)

| Option | Module Name | Defensive Checks & Hardening Coverage |
| :---: | :--- | :--- |
| **`[0]`** | **Set / Change Target DC** | Configures target Domain Controller IP, AD domain FQDN, bind credentials, and LDAPS (`Port 636`) / LDAP (`Port 389`) transport. |
| **`[1]`** | **Audit Password Policy & User Flags** | Audits minimum password length (`>= 14`), account lockout threshold (`<= 5`), `PasswordNeverExpires`, AS-REP Roasting (`DONT_REQ_PREAUTH`), and reversible encryption flags. |
| **`[2]`** | **Audit Privileged Groups** | Audits Tier-0 and privileged group memberships (`Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Administrators`) against least-privilege baselines. |
| **`[3]`** | **Detect Stale Accounts (90+ Days)** | Identifies enabled user accounts inactive for `> 90` days and active accounts that have never logged on. |
| **`[4]`** | **Check SMB Signing & SMBv1** | Probes TCP `445` with raw SMBv1 and 104-byte SMBv2/v3 Negotiate frames to verify legacy SMBv1 is disabled and SMB message signing is required. |
| **`[5]`** | **GPO Enforcement, SYSVOL & Anonymous LDAP Bind Audit** | Tests anonymous LDAP null-bind enumeration on TCP `389`, inventories domain Group Policy Objects (GPOs), and flags orphaned disabled GPOs. |
| **`[6]`** | **Audit WinRM & Remote Management Exposure** | Scans WinRM HTTP (`5985`) cleartext exposure and WinRM HTTPS (`5986`) availability with GPO and firewall remediation guidance. |
| **`[7]`** | **Audit Protected Users & Tier-0 Hygiene** | Verifies secondary Domain Admins are hardened inside the `Protected Users` security group to block NTLM/RC4 and credential caching. |
| **`[8]`** | **Cross-Platform AD Domain Join (Windows PC / macOS / Linux)** | Auto-detects host OS and joins **Windows PCs** (`Add-Computer`), **macOS** (`dsconfigad`), or **Linux** (`realm join` / `pam-auth-update`) to Active Directory. |
| **`[9]`** | **Audit DNS Zone Transfer (`dig axfr`)** | Tests whether the Domain Controller DNS service allows unauthenticated zone transfers (`AXFR`) with `dnsmgmt.msc` and `Set-DnsServerPrimaryZone` fixes. |
| **`[10]`** | **Audit Kerberoasting SPNs & MachineAccountQuota** | Detects enabled standard user accounts with Service Principal Names (`SPNs`) and checks `ms-DS-MachineAccountQuota` (`0` recommended). |
| **`[11]`** | **Audit LAPS Deployment Coverage** | Inspects the Active Directory schema and member computer objects for Windows LAPS (`msLAPS-PasswordExpirationTime`) and Legacy LAPS coverage. |
| **`[12]`** | **Audit AD CS Certificate Templates (ESC1)** | Audits `pKICertificateTemplate` objects in the Configuration partition for ESC1 (`Enrollee Supplies Subject` + `Client Authentication`) exposure. |
| **`[13]`** | **Endpoint OS, Drive, Hardware & Software Health (Win/Mac/Linux)** | Audits disk space, SMART health, BitLocker/FileVault encryption, Windows Defender/Gatekeeper, kernel `dmesg` errors, and `dpkg` package integrity. |
| **`[14]`** | **Local Network Analytics & Misconfiguration Audit (Win/Mac/Linux)** | Checks DC reachability, local AD DNS resolution, LLMNR poisoning exposure, IP forwarding, and socket exposure with step-by-step fixes. |
| **`[15]`** | **Full Audit + Export HTML/JSON/PS1 Report** | Runs all automated enterprise modules and exports a **two-table HTML compliance scorecard** (Flagged Security Risks + Passed Compliance Controls), JSON data, and a `.ps1` remediation script. |

---

## Quick Start

### Option A: Download Standalone Releases (Linux & Windows)
Download the precompiled `v2.1.0` executables from the [GitHub Releases](https://github.com) page:
```bash
wget https://github.com
wget https://github.com.sha256
sha256sum -c ad_hardener.sha256 && chmod +x ad_hardener && ./ad_hardener
```

### Option B: Run from Source (Linux / macOS / Windows)
```bash
git clone https://github.com
cd AD-Hardener-
pip install ldap3
python3 ad_hardener.py
```

---

## License
This project is licensed under the [MIT License](LICENSE).

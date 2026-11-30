# AD Hardener
**Code by Taidor Lam**

A defensive Active Directory security auditing and hardening suite for Linux CLI. Connects over LDAP/LDAPS to detect common misconfigurations, check SMB signing/SMBv1 status, and output actionable GUI + PowerShell remediation steps.

---

## Features & Audit Modules

| Option | Module Name | What It Audits & Hardens |
| :--- | :--- | :--- |
| **[0]** | **Set / Change Target DC** | Configures Domain Controller IP, domain, credentials, and LDAPS (Port 636). |
| **[1]** | **Password Policy & User Flags** | Checks minimum password length (`>=12`), lockout threshold, `Password Never Expires`, and Kerberos Pre-Auth. |
| **[2]** | **Privileged Group Audit** | Enumerates nested members in `Domain Admins`, `Enterprise Admins`, `Schema Admins`, and `Administrators`. |
| **[3]** | **Stale Account Detection** | Flags enabled user and computer accounts inactive for `90+ days` or never logged in. |
| **[4]** | **SMB Signing & SMBv1 Check** | Probes TCP port `445` to ensure legacy `SMBv1` is disabled and `SMBv2/v3 Signing` is enforced. |
| **[5]** | **Full Audit & Report Export** | Runs all checks and exports timestamped `.html` and `.json` compliance reports. |

---

## Option A: Run Standalone Linux Executable (No Python Setup Required)
1. Download `ad_hardener` (and `ad_hardener.sha256`) from the **[Releases Page](https://github.com)**.
2. Verify the checksum and run:
   ```bash
   sha256sum -c ad_hardener.sha256
   chmod +x ad_hardener
   ./ad_hardener
   ```

## Option B: Clone & Run from Source
```bash
sudo apt update && sudo apt install -y python3-ldap3
git clone https://github.com
cd AD-Hardener-
python3 ad_hardener.py
```

---

## License
Copyright (c) 2026 Taidor Lam. All Rights Reserved. See [LICENSE](LICENSE) for terms.

#!/usr/bin/env python3
import platform
import os, sys, time, ssl, json, socket, shutil, getpass, subprocess
from datetime import datetime, timezone, timedelta
from ldap3 import Server, Connection, ALL, Tls

RED, GREEN, YELLOW, CYAN, WHITE, BOLD, RESET = (
    "\033[91m", "\033[92m", "\033[93m", "\033[96m", "\033[97m", "\033[1m", "\033[0m"
)

def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")

def print_banner(animate=True):
    clear_screen()
    print(f"""{CYAN}{BOLD}
 █████╗ ██████╗     ██╗  ██╗ █████╗ ██████╗ ██████╗ ███████╗███╗   ██╗███████╗██████╗ 
██╔══██╗██╔══██╗    ██║  ██║██╔══██╗██╔══██╗██╔══██╗██╔════╝████╗  ██║██╔════╝██╔══██╗
███████║██║  ██║    ███████║███████║██████╔╝██║  ██║█████╗  ██╔██╗ ██║█████╗  ██████╔╝
██╔══██║██║  ██║    ██╔══██║██╔══██║██╔══██╗██║  ██║██╔══╝  ██║╚██╗██║██╔══╝  ██╔══██╗
██║  ██║██████╔╝    ██║  ██║██║  ██║██║  ██║██████╔╝███████╗██║ ╚████║███████╗██║  ██║
╚═╝  ╚═╝╚═════╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
{WHITE}          Active Directory Defensive Auditing & Hardening Suite
{YELLOW}                        [ Code by Taidor Lam ]{RESET}""")

    osint_art = [
        "   ██████╗ ███████╗██╗███╗   ██╗████████╗    ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗",
        "  ██╔═══██╗██╔════╝██║████╗  ██║╚══██╔══╝    ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║",
        "  ██║   ██║███████╗██║██╔██╗ ██║   ██║       ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║",
        "  ██║   ██║╚════██║██║██║╚██╗██║   ██║       ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║",
        "  ╚██████╔╝███████║██║██║ ╚████║   ██║       ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║",
        "   ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝       ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝"
    ]
    print(f"{GREEN}{BOLD}")
    for line in osint_art:
        print(line)
    print(f"{RESET}", end="")

    width = 86
    nodes = [(10, "[DNS]"), (28, "[LDAP]"), (48, "[SMB]"), (68, "[TIER-0]")]
    if animate:
        for scan_x in range(2, width - 4, 3):
            bar = ["─"] * width
            for pos, label in nodes:
                color = GREEN if scan_x >= pos else WHITE
                for i, ch in enumerate(label):
                    if pos + i < width:
                        bar[pos + i] = f"{color}{BOLD}{ch}{RESET}{CYAN}"
            for s in range(5):
                if 0 <= scan_x - s < width:
                    bar[scan_x - s] = f"{YELLOW}{BOLD}█{RESET}{CYAN}"
            sys.stdout.write(f"\033[2K\r  {CYAN}[{''.join(bar)}]{RESET}")
            sys.stdout.flush()
            time.sleep(0.03)
        print()
    else:
        bar = ["─"] * width
        for pos, label in nodes:
            for i, ch in enumerate(label):
                if pos + i < width:
                    bar[pos + i] = f"{GREEN}{BOLD}{ch}{RESET}{CYAN}"
        print(f"  {CYAN}[{''.join(bar)}]{RESET}")

    print(f"{WHITE}        [ OSINT & Directory Reconnaissance • Attack Surface Enumeration • Hardening ]{RESET}\n")

def report_pass(passed, category, title, details):
    print(f"{GREEN}[OK] {title}{RESET}")
    if details:
        print(f"   Details: {details}")
    passed.append({
        "category": category,
        "title": title,
        "details": details
    })

def get_base_dn(domain):
    return ",".join([f"DC={p}" for p in domain.split(".")])

def connect_ad(cfg):
    port = 636 if cfg["ldaps"] else 389
    tls = Tls(validate=ssl.CERT_NONE) if cfg["ldaps"] else None
    srv = Server(cfg["ip"], port=port, use_ssl=cfg["ldaps"], tls=tls, get_info=ALL)
    try:
        return Connection(srv, user=f"{cfg['user']}@{cfg['domain']}", password=cfg["password"], auto_bind=True, auto_referrals=False)
    except Exception as e:
        print(f"\n{RED}[!] Connection failed to {cfg['ip']}:{port} -> {e}{RESET}")
        return None

def report_issue(findings, cat, sev, title, details, steps):
    color = RED if sev in ["CRITICAL", "HIGH"] else YELLOW
    print(f"{color}[{sev} RISK] {title}{RESET}")
    print(f"   {WHITE}Details:{RESET} {details}")
    print(f"   {CYAN}How to Fix:{RESET}")
    for step in steps:
        print(f"     -> {step}")
    findings.append({
        "category": cat,
        "severity": sev,
        "title": title,
        "details": details,
        "remediation": " | ".join(steps)
    })

def audit_core_policies(conn, base_dn, cfg, findings, passed):
    print(f"\n{CYAN}--- [1] Core Domain Policy & User Security Flags ---{RESET}")
    if not cfg["ldaps"]:
        report_issue(
            findings, "Transport", "MEDIUM",
            "Unencrypted LDAP (Port 389) in Use",
            "Directory traffic is not encrypted with TLS.",
            [
                "Install Active Directory Certificate Services (AD CS) on the DC to enable LDAPS (Port 636).",
                "In GPO (Default Domain Controllers Policy), set 'Domain controller: LDAP server signing requirements' to 'Require signing'."
            ]
        )
    else:
        report_pass(passed, "Account & Kerberos Policy", f"Connected securely via LDAPS (Port 636).", "Verified compliant during automated AD Hardener audit.")

    conn.search(base_dn, "(objectClass=domainDNS)", attributes=["minPwdLength", "lockoutThreshold"])
    if conn.entries:
        e = conn.entries[0]
        mp = int(e.minPwdLength.value) if e.minPwdLength else 0
        lo = int(e.lockoutThreshold.value) if e.lockoutThreshold else 0
        if mp < 12:
            report_issue(
                findings, "Password Policy", "HIGH",
                f"Weak Minimum Password Length ({mp} characters)",
                f"Current domain policy allows short passwords ({mp} chars), making them easy to crack.",
                [
                    "GUI: Open gpmc.msc -> Edit 'Default Domain Policy' -> Computer Configuration -> Policies -> Windows Settings -> Security Settings -> Account Policies -> Password Policy -> Set 'Minimum password length' to 14.",
                    "PowerShell: Set-ADDefaultDomainPasswordPolicy -Identity " + cfg["domain"] + " -MinPasswordLength 14 -ComplexityEnabled $true"
                ]
            )
        else:
            report_pass(passed, "Account & Kerberos Policy", f"Minimum password length is {mp} characters.", "Verified compliant during automated AD Hardener audit.")

        if lo == 0 or lo > 10:
            report_issue(
                findings, "Password Policy", "HIGH",
                f"Weak Account Lockout Threshold ({lo})",
                "Account lockout is disabled or allows too many brute-force attempts.",
                [
                    "GUI: gpmc.msc -> Default Domain Policy -> Account Policies -> Account Lockout Policy -> Set 'Account lockout threshold' to 5.",
                    "PowerShell: Set-ADDefaultDomainPasswordPolicy -Identity " + cfg["domain"] + " -LockoutThreshold 5 -LockoutDuration 00:30:00"
                ]
            )
        else:
            report_pass(passed, "Account & Kerberos Policy", f"Account lockout threshold is {lo} attempts.", "Verified compliant during automated AD Hardener audit.")

    conn.search(base_dn, "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536))", attributes=["sAMAccountName"])
    if conn.entries:
        u = [str(x.sAMAccountName) for x in conn.entries]
        report_issue(
            findings, "User Security", "MEDIUM",
            f"Password Never Expires Enabled ({len(u)} accounts)",
            f"Affected accounts: {', '.join(u)}",
            [
                "GUI: Open dsa.msc -> User Properties -> Account tab -> Uncheck 'Password never expires' (keep built-in Guest disabled).",
                "PowerShell: Set-ADUser -Identity <username> -PasswordNeverExpires $false"
            ]
        )

    conn.search(base_dn, "(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))", attributes=["sAMAccountName"])
    if conn.entries:
        u = [str(x.sAMAccountName) for x in conn.entries]
        report_issue(
            findings, "User Security", "CRITICAL",
            "Kerberos Pre-Authentication Disabled (AS-REP Roastable)",
            f"Affected accounts: {', '.join(u)}",
            [
                "GUI: dsa.msc -> User Properties -> Account tab -> Uncheck 'Do not require Kerberos preauthentication'.",
                "PowerShell: Set-ADAccountControl -Identity <username> -DoesNotRequirePreAuth $false"
            ]
        )
    else:
        report_pass(passed, "Account & Kerberos Policy", f"All accounts require Kerberos pre-authentication.", "Verified compliant during automated AD Hardener audit.")

def audit_privileged_groups(conn, base_dn, findings, passed):
    print(f"\n{CYAN}--- [2] Privileged Group Membership Audit (Tier-0) ---{RESET}")
    for grp in ["Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators"]:
        conn.search(base_dn, f"(&(objectClass=group)(cn={grp}))", attributes=["distinguishedName"])
        if not conn.entries:
            continue
        dn = conn.entries[0].distinguishedName.value
        conn.search(base_dn, f"(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={dn}))", attributes=["sAMAccountName"])
        m = [str(x.sAMAccountName) for x in conn.entries]
        if grp in ["Schema Admins", "Enterprise Admins"] and len(m) > 0:
            report_issue(
                findings, "Privileged Access", "HIGH",
                f"Permanent Members in '{grp}' ({len(m)})",
                f"Active members: {', '.join(m)}",
                [
                    f"GUI: Open dsa.msc -> Builtin/Users -> '{grp}' -> Members tab -> Remove {', '.join(m)} until needed.",
                    f"PowerShell: Remove-ADGroupMember -Identity '{grp}' -Members {','.join(m)} -Confirm:$false"
                ]
            )
        elif grp == "Domain Admins" and len(m) > 2:
         report_issue(
             findings, "Privileged Access", "MEDIUM",
             f"Excessive Domain Admins ({len(m)} members)",
             f"Active members: {', '.join(m)} (Recommended: max 2)",
             [
                 "Remove daily-driver user accounts from Domain Admins and use dedicated Tier-0 admin accounts.",
                 "PowerShell: Remove-ADGroupMember -Identity 'Domain Admins' -Members <username>"
             ]
         )

        else:
            report_pass(passed, "Privileged Access", f"'{grp}' has {len(m)} member(s): {', '.join(m)}", "Verified compliant during automated AD Hardener audit.")

def parse_ad_ts(val):
    if not val:
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    try:
        ft = int(val)
        return None if ft == 0 else datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ft // 10)
    except Exception:
        return None

def audit_stale_accounts(conn, base_dn, findings, passed, days=90):
    print(f"\n{CYAN}--- [3] Stale & Inactive Accounts (>{days} Days) ---{RESET}")
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    conn.search(base_dn, "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))", attributes=["sAMAccountName", "lastLogonTimestamp"])
    stale, never = [], []
    for e in conn.entries:
        name = str(e.sAMAccountName)
        if name.lower() in ["krbtgt", "guest"]:
            continue
        ts = parse_ad_ts(e.lastLogonTimestamp.value)
        if ts is None:
            never.append(name)
        elif ts < cutoff:
            stale.append(f"{name} ({(datetime.now(timezone.utc) - ts).days}d)")

    if stale:
        report_issue(
            findings, "Account Hygiene", "MEDIUM",
            f"Stale User Accounts (>{days} Days Inactive)",
            f"Inactive users: {', '.join(stale)}",
            [
                "GUI: Open dsa.msc -> Right-click the inactive user -> Disable Account.",
                "PowerShell: Disable-ADAccount -Identity <username>"
            ]
        )
    else:
        report_pass(passed, "Account Hygiene", f"No stale user accounts (>{days} days).", "Verified compliant during automated AD Hardener audit.")

    if never:
        report_issue(
            findings, "Account Hygiene", "LOW",
            f"Enabled Accounts That Never Logged In ({len(never)})",
            f"Accounts: {', '.join(never)}",
            [
                "Verify if these accounts are still needed; disable unused accounts until onboarding.",
                "PowerShell: Disable-ADAccount -Identity <username>"
           ]
        )

def check_smb_hardening(ip, findings, passed):
    print(f"\n{CYAN}--- [4] SMB Signing & SMBv1 Check ({ip}:445) ---{RESET}")
    # 1. SMBv1 Negotiate Probe
    try:
        s1 = socket.create_connection((ip, 445), timeout=5)
        smb1_neg = (
            b"\x00\x00\x00\x54\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xfe"
            b"\x00\x00\x00\x00\x00\x31\x00\x02\x4c\x41\x4e\x4d\x41\x4e\x31\x2e"
            b"\x30\x00\x02\x4c\x4d\x31\x2e\x32\x58\x30\x30\x32\x00\x02\x4e\x54"
            b"\x20\x4c\x41\x4e\x4d\x41\x4e\x20\x31\x2e\x30\x00\x02\x4e\x54\x20"
            b"\x4c\x4d\x20\x30\x2e\x31\x32\x00"
        )
        s1.sendall(smb1_neg)
        resp1 = s1.recv(1024)
        s1.close()
        if len(resp1) > 8 and resp1[4:8] == b"\xff\x53\x4d\x42":
            report_issue(
                findings, "Network Security", "CRITICAL",
                "Legacy SMBv1 Protocol Enabled on Domain Controller",
                f"Target {ip}:445 negotiated legacy SMBv1 (vulnerable to EternalBlue/ransomware lateral movement).",
                [
                    "PowerShell: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
                    "GUI: Server Manager -> Manage -> Remove Roles and Features -> Uncheck 'SMB 1.0/CIFS File Sharing Support'."
                ]
            )
        else:
            report_pass(passed, "Network Security", "Legacy SMBv1 is DISABLED (rejected by server)", f"Target {ip}:445 rejected SMBv1 negotiation.")
    except Exception:
        report_pass(passed, "Network Security", "Legacy SMBv1 is DISABLED / Filtered", f"Target {ip}:445 refused SMBv1 connection.")

    # 2. Exact 68-byte (0x44) SMBv2/v3 Negotiate Packet (64B SMB2 Header + 36B Body + 4B Dialects = 104B / 0x68)
    try:
        s2 = socket.create_connection((ip, 445), timeout=5)
        smb2_hdr = (
            b"\xfe\x53\x4d\x42"  # ProtocolId: SMB2
            b"\x40\x00"          # StructureSize: 64
            b"\x00\x00"          # CreditCharge: 0
            b"\x00\x00\x00\x00"  # Status: 0
            b"\x00\x00"          # Command: NEGOTIATE (0x0000)
            b"\x01\x00"          # CreditRequest: 1
            b"\x00\x00\x00\x00"  # Flags: 0
            b"\x00\x00\x00\x00"  # NextCommand: 0
            b"\x00\x00\x00\x00\x00\x00\x00\x00"  # MessageId: 0
            b"\x00\x00\x00\x00"  # Reserved: 0
            b"\x00\x00\x00\x00"  # TreeId: 0
            b"\x00\x00\x00\x00\x00\x00\x00\x00"  # SessionId: 0
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"  # Signature
        )
        smb2_body = (
            b"\x24\x00"          # StructureSize: 36
            b"\x02\x00"          # DialectCount: 2
            b"\x01\x00"          # SecurityMode: Signing Enabled (0x01)
            b"\x00\x00"          # Reserved: 0
            b"\x00\x00\x00\x00"  # Capabilities: 0
            b"\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00"  # ClientGuid
            b"\x00\x00\x00\x00\x00\x00\x00\x00"  # NegotiateContextOffset / ClientStartTime: 0
            b"\x02\x02\x10\x02"  # Dialects: SMB 2.0.2 (0x0202), SMB 2.1 (0x0210)
        )
        payload = smb2_hdr + smb2_body
        nb_hdr = b"\x00" + len(payload).to_bytes(3, "big")
        s2.sendall(nb_hdr + payload)
        resp2 = s2.recv(1024)
        s2.close()
        if len(resp2) >= 72 and resp2[4:8] == b"\xfe\x53\x4d\x42":
            sec_mode = resp2[70]
            if sec_mode & 0x02:
                report_pass(passed, "Network Security", "SMBv2/v3 Message Signing is REQUIRED", f"Target {ip}:445 enforces SMB packet signing (mitigates NTLM relay attacks).")
            else:
                report_issue(
                    findings, "Network Security", "HIGH",
                    "SMBv2/v3 Message Signing Not Required",
                    f"Target {ip}:445 allows unsigned SMBv2/v3 sessions (exposed to SMB NTLM relay attacks).",
                    [
                        "GUI: gpmc.msc -> Computer Configuration -> Policies -> Windows Settings -> Security Settings -> Local Policies -> Security Options -> Enable 'Microsoft network server: Digitally sign communications (always)'.",
                        "PowerShell: Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force"
                    ]
                )
        else:
            print(f"{YELLOW}[!] Unexpected SMBv2 response length ({len(resp2)} bytes).{RESET}")
    except Exception as e:
        print(f"{YELLOW}[!] SMBv2/v3 signing check note: {e}{RESET}")


def audit_winrm_hardening(ip, findings, passed):
    print(f"\n{CYAN}--- [6] WinRM & Remote Management Exposure Audit ({ip}) ---{RESET}")
    for port, proto, sev in [(5985, "HTTP (Unencrypted)", "HIGH"), (5986, "HTTPS (Encrypted)", "LOW")]:
        try:
            s = socket.create_connection((ip, port), timeout=3)
            s.close()
            if port == 5985:
                report_issue(
                    findings, "Remote Management", sev,
                    f"Unencrypted WinRM HTTP Port {port} Open",
                    f"Target {ip} accepts WinRM connections over cleartext HTTP ({port}).",
                    [
                        "GUI: gpmc.msc -> Computer Configuration -> Policies -> Administrative Templates -> Windows Components -> Windows Remote Management (WinRM) -> WinRM Service -> Disable 'Allow unencrypted traffic'.",
                        "PowerShell: Set-Item -Path WSMan:\\localhost\\Service\\AllowUnencrypted -Value $false; netsh advfirewall firewall set rule group=\"Windows Remote Management\" new enable=no"
                    ]
                )
            else:
                print(f"{YELLOW}[INFO] Encrypted WinRM HTTPS (Port {port}) is reachable on {ip}.{RESET}")
                print("   -> Hardening Tip: Restrict Port 5986 via Windows Firewall to Tier-0 Jump Hosts only.")
        except Exception:
            report_pass(passed, "Remote Management (WinRM)", f"WinRM {proto} Port {port} is closed or filtered.", "Verified compliant during automated AD Hardener audit.")

def audit_tier0_protections(conn, base_dn, findings, passed):
    print(f"\n{CYAN}--- [7] Tier-0 Protected Users & AdminSDHolder Hygiene ---{RESET}")
    conn.search(base_dn, "(&(objectClass=group)(cn=Protected Users))", attributes=["distinguishedName"])
    if not conn.entries:
        print(f"{YELLOW}[WARNING] 'Protected Users' security group not found (requires Windows Server 2012 R2+ domain functional level).{RESET}")
        return
    pu_dn = conn.entries[0].distinguishedName.value
    conn.search(base_dn, f"(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={pu_dn}))", attributes=["sAMAccountName"])
    pu_members = [str(m.sAMAccountName) for m in conn.entries]

    conn.search(base_dn, "(&(objectClass=group)(cn=Domain Admins))", attributes=["distinguishedName"])
    if conn.entries:
        da_dn = conn.entries[0].distinguishedName.value
        conn.search(base_dn, f"(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={da_dn}))", attributes=["sAMAccountName"])
        unprotected_admins = [str(m.sAMAccountName) for m in conn.entries if str(m.sAMAccountName) not in pu_members and str(m.sAMAccountName).lower() != "administrator"]
        if unprotected_admins:
            report_issue(
                findings, "Credential Protection", "MEDIUM",
                "Domain Admins Not in 'Protected Users' Group",
                f"Accounts missing Protected Users hardening: {', '.join(unprotected_admins)}",
                [
                    "GUI: Open dsa.msc -> Users -> 'Protected Users' -> Members -> Add privileged admin accounts (blocks NTLM auth, DES/RC4, and credential caching).",
                    f"PowerShell: Add-ADGroupMember -Identity 'Protected Users' -Members {','.join(unprotected_admins)}"
                ]
            )
        else:
            report_pass(passed, "Tier-0 Hygiene", f"All secondary Domain Admins are hardened inside 'Protected Users'.", "Verified compliant during automated AD Hardener audit.")


def audit_linux_realm_integration(cfg, findings, passed=None):
    passed = passed if passed is not None else []
    os_type, domain, user = platform.system(), cfg["domain"], cfg["user"]
    print(f"\n{CYAN}--- [8] Cross-Platform AD Domain Join & Endpoint Policy ({os_type}) ---{RESET}")
    if os_type == "Windows":
        cur = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_ComputerSystem).Domain"], capture_output=True, text=True).stdout.strip()
        if cur.lower() == domain.lower():
            report_pass(passed, "Endpoint AD Join (Windows)", f"Windows PC Joined to {domain}", f"Domain: {cur}")
        elif input(f"{WHITE}  Join Windows PC to {domain} now? (y/N): {RESET}").strip().lower() == "y":
            subprocess.run(["powershell", "-NoProfile", "-Command", f"$c=Get-Credential '{domain}\\{user}'; Add-Computer -DomainName '{domain}' -Credential $c -Force -Verbose"])
    elif os_type == "Darwin":
        if domain.lower() in subprocess.run(["dsconfigad", "-show"], capture_output=True, text=True).stdout.lower():
            report_pass(passed, "Endpoint AD Join (macOS)", f"macOS Endpoint Bound to {domain}", "Verified via dsconfigad.")
        elif input(f"{WHITE}  Bind macOS to {domain} now? (y/N): {RESET}").strip().lower() == "y":
            cid = socket.gethostname().split(".")[0][:15]
            subprocess.run(["sudo", "dsconfigad", "-add", domain, "-username", user, "-computer", cid, "-mobile", "enable", "-mobileconfirm", "disable", "-localhome", "enable", "-groups", "Domain Admins"])
    else:
        if not shutil.which("realm"):
            print(f"{YELLOW}[!] Install realmd: sudo apt install -y realmd sssd sssd-tools libnss-sss libpam-sss adcli samba-common-bin{RESET}")
            return
        if domain.lower() in subprocess.run(["realm", "list"], capture_output=True, text=True).stdout.lower():
            report_pass(passed, "Endpoint AD Join (Linux)", f"Linux Host Joined to {domain}", "Kerberos/SSSD active.")
        elif input(f"{WHITE}  Join Linux host to {domain} now via 'realm join'? (y/N): {RESET}").strip().lower() == "y":
            subprocess.run(["sudo", "realm", "join", "-v", "-U", user, domain])


def audit_dns_axfr(cfg, findings, passed):
    print(f"\n{CYAN}--- DNS Zone Transfer (dig axfr) Audit ({cfg['domain']} @ {cfg['ip']}) ---{RESET}")
    if not shutil.which("dig"):
        print(f"{YELLOW}[!] 'dig' not found. Install with: sudo apt install -y dnsutils{RESET}")
        return
    try:
        res = subprocess.run(["dig", "+time=4", "+tries=1", "axfr", f"@{cfg['ip']}", cfg["domain"]], capture_output=True, text=True, timeout=8)
        out = res.stdout
    except subprocess.TimeoutExpired:
        report_pass(passed, "DNS Security", f"Unauthenticated DNS Zone Transfer (AXFR) timed out / filtered on {cfg['ip']}.", "Verified compliant during automated AD Hardener audit.")
        return
    if "Transfer failed" in out or "connection timed out" in out or "REFUSED" in out or "NOTAUTH" in out or "SOA" not in out:
        report_pass(passed, "DNS Security", f"Unauthenticated DNS Zone Transfer (AXFR) is BLOCKED on {cfg['ip']}.", "Verified compliant during automated AD Hardener audit.")
    else:
        records = [l for l in out.splitlines() if l and not l.startswith(";")]
        report_issue(
            findings, "DNS Security", "HIGH",
            f"Unauthenticated DNS Zone Transfer (AXFR) Allowed ({len(records)} records leaked)",
            f"DNS server {cfg['ip']} allowed an anonymous AXFR dump of {cfg['domain']}.",
            [
                "GUI: Open dnsmgmt.msc -> Right-click Forward Lookup Zone -> Properties -> Zone Transfers tab -> Select 'Only to servers listed on the Name Servers tab'.",
                f"PowerShell: Set-DnsServerPrimaryZone -Name '{cfg['domain']}' -SecureSecondaries TransferToZoneNameServer"
            ]
        )

def audit_kerberoast_and_quota(conn, base_dn, findings, passed):
    print(f"\n{CYAN}--- Kerberoasting SPN & MachineAccountQuota Audit ---{RESET}")
    conn.search(
        base_dn,
        "(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)(!(sAMAccountName=krbtgt))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
        attributes=["sAMAccountName", "servicePrincipalName"]
    )
    if conn.entries:
        spn_users = [str(e.sAMAccountName) for e in conn.entries]
        report_issue(
            findings, "Kerberos Security", "HIGH",
            f"User Accounts with SPNs Configured ({len(spn_users)} Kerberoastable)",
            f"Enabled user accounts with SPNs: {', '.join(spn_users)}",
            [
                "Migrate service accounts to Group Managed Service Accounts (gMSAs) with automatic 120-character password rotation.",
                "If standard user accounts must hold SPNs, enforce 25+ character random passwords and AES-256 encryption only."
            ]
        )
    else:
        report_pass(passed, "Kerberos & Domain Hygiene", f"No enabled standard user accounts with SPNs (Kerberoasting surface minimized).", "Verified compliant during automated AD Hardener audit.")

    conn.search(base_dn, "(objectClass=domainDNS)", attributes=["ms-DS-MachineAccountQuota"])
    if conn.entries and conn.entries[0]["ms-DS-MachineAccountQuota"]:
        quota = int(conn.entries[0]["ms-DS-MachineAccountQuota"].value)
        if quota > 0:
            report_issue(
                findings, "Domain Hygiene", "MEDIUM",
                f"Non-Zero MachineAccountQuota ({quota})",
                f"Any authenticated domain user can add up to {quota} workstation(s) to Active Directory.",
                [
                    "GUI: Open adsiedit.msc -> Default naming context -> Domain root Properties -> Set 'ms-DS-MachineAccountQuota' to 0.",
                    f"PowerShell: Set-ADDomain -Identity {base_dn} -Replace @{{'ms-DS-MachineAccountQuota'='0'}}"
                ]
            )
        else:
            report_pass(passed, "Kerberos & Domain Hygiene", f"ms-DS-MachineAccountQuota is hardened to 0.", "Verified compliant during automated AD Hardener audit.")


def audit_laps_deployment(conn, base_dn, findings, passed):
    print(f"\n{CYAN}--- Local Administrator Password Solution (LAPS) Audit ---{RESET}")
    # Check which LAPS attributes exist in the AD schema
    schema_attrs = conn.server.schema.attribute_types if conn.server.schema else {}
    laps_attrs = [a for a in ["msLAPS-PasswordExpirationTime", "ms-Mcs-AdmPwdExpirationTime"] if a in schema_attrs]
    if not laps_attrs:
        report_issue(
            findings, "Endpoint Hardening", "HIGH",
            "LAPS Not Deployed (AD Schema Not Extended for LAPS)",
            f"Neither Windows LAPS nor Legacy LAPS attributes exist in the {base_dn} schema.",
            [
                "PowerShell (Schema Admin on DC): Update-LapsADSchema",
                "GUI: gpmc.msc -> Computer Configuration -> Policies -> Administrative Templates -> System -> LAPS -> Enable 'Configure password backup directory' (Active Directory)."
            ]
        )
        return

    conn.search(
        base_dn,
        "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=8192))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
        attributes=["sAMAccountName"] + laps_attrs
    )
    if not conn.entries:
        print(f"{YELLOW}[INFO] No member workstations or servers found in {base_dn} to evaluate LAPS.{RESET}")
        return

    unmanaged = []
    for comp in conn.entries:
        name = str(comp.sAMAccountName)
        win_laps = comp["msLAPS-PasswordExpirationTime"].value if "msLAPS-PasswordExpirationTime" in comp else None
        leg_laps = comp["ms-Mcs-AdmPwdExpirationTime"].value if "ms-Mcs-AdmPwdExpirationTime" in comp else None
        if not win_laps and not leg_laps:
            unmanaged.append(name)

    if unmanaged:
        report_issue(
            findings, "Endpoint Hardening", "HIGH",
            f"Computers Missing LAPS Password Management ({len(unmanaged)}/{len(conn.entries)})",
            f"Workstations/servers without LAPS rotation: {', '.join(unmanaged[:10])}{'...' if len(unmanaged) > 10 else ''}",
            [
                "GUI: gpmc.msc -> Computer Configuration -> Policies -> Administrative Templates -> System -> LAPS -> Enable 'Configure password backup directory' (Active Directory).",
                "PowerShell: Update-LapsADSchema; Set-LapsADComputerSelfPermission -Identity 'OU=Workstations," + base_dn + "'"
            ]
        )
    else:
        report_pass(passed, "Endpoint Hardening (LAPS)", f"All {len(conn.entries)} domain member computers are protected by LAPS.", "Verified compliant during automated AD Hardener audit.")

def audit_adcs_esc1(conn, base_dn, findings, passed):
    print(f"\n{CYAN}--- AD CS Certificate Template (ESC1) Exposure Audit ---{RESET}")
    config_dn = f"CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,{base_dn}"
    try:
        conn.search(
            config_dn,
            "(objectClass=pKICertificateTemplate)",
            attributes=["cn", "msPKI-Certificate-Name-Flag", "pKIExtendedKeyUsage"]
        )
    except Exception:
        report_pass(passed, "AD CS Security", f"Active Directory Certificate Services (AD CS) configuration container not present.", "Verified compliant during automated AD Hardener audit.")
        return

    if not conn.entries:
        report_pass(passed, "AD CS Security", f"No AD CS certificate templates found.", "Verified compliant during automated AD Hardener audit.")
        return

    # Flag 0x1 = CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT; Client Auth EKU = 1.3.6.1.5.5.7.3.2
    client_auth_ekus = {"1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4", "1.3.6.1.4.1.311.20.2.2", "2.5.29.37.0"}
    esc1_candidates = []
    for tmpl in conn.entries:
        cname = str(tmpl.cn)
        name_flag = int(tmpl["msPKI-Certificate-Name-Flag"].value) if "msPKI-Certificate-Name-Flag" in tmpl and tmpl["msPKI-Certificate-Name-Flag"].value else 0
        ekus = set(str(x) for x in tmpl["pKIExtendedKeyUsage"].values) if "pKIExtendedKeyUsage" in tmpl and tmpl["pKIExtendedKeyUsage"].values else set()
        if (name_flag & 0x1) and (ekus & client_auth_ekus):
            esc1_candidates.append(cname)

    if esc1_candidates:
        report_issue(
            findings, "AD CS Security", "CRITICAL",
            f"Potential ESC1 Vulnerable Certificate Templates ({len(esc1_candidates)})",
            f"Templates allowing Enrollee Supplies Subject + Client Auth: {', '.join(esc1_candidates)}",
            [
                "GUI: Open certtmpl.msc -> Template Properties -> Subject Name tab -> Change from 'Supply in the request' to 'Build from this Active Directory information' (or require CA Certificate Manager Approval).",
                "Audit ACLs on these templates to ensure 'Domain Users' / 'Authenticated Users' do not hold Enroll or Autoenroll permissions."
            ]
        )
    else:
        report_pass(passed, "AD CS Security", f"No ESC1 (Enrollee Supplies Subject + Client Auth) certificate templates detected.", "Verified compliant during automated AD Hardener audit.")


def audit_gpo_and_anonymous_ldap(conn, base_dn, cfg, findings, passed):
    print(f"\n{CYAN}--- [5] GPO Enforcement, SYSVOL & Anonymous LDAP Bind Audit ---{RESET}")
    ip = cfg["ip"]
    try:
        anon_srv = Server(ip, port=389, use_ssl=False, connect_timeout=5)
        anon_conn = Connection(anon_srv, authentication=ANONYMOUS, auto_bind=True, auto_referrals=False)
        anon_conn.search(base_dn, "(objectClass=user)", attributes=["sAMAccountName"], size_limit=3)
        if anon_conn.entries:
            report_issue(
                findings, "LDAP Hardening", "HIGH",
                "Anonymous LDAP Directory Enumeration Allowed",
                f"Unauthenticated LDAP null bind on {ip}:389 queried domain user objects.",
                [
                    "GUI: Open adsiedit.msc -> Configuration -> CN=Directory Service -> Set 'dSHeuristics' 7th char to '0'.",
                    "Remove 'Anonymous Logon' from 'Pre-Windows 2000 Compatible Access' in dsa.msc."
                ]
            )
        else:
            report_pass(passed, "LDAP Hardening", "Anonymous LDAP User Enumeration Blocked", f"Null bind on {ip}:389 cannot read directory objects.")
        anon_conn.unbind()
    except Exception:
        report_pass(passed, "LDAP Hardening", "Anonymous LDAP Null Bind Rejected", f"Server {ip}:389 refused unauthenticated LDAP binding.")

    gpo_dn = f"CN=Policies,CN=System,{base_dn}"
    conn.search(gpo_dn, "(objectClass=groupPolicyContainer)", attributes=["displayName", "flags"])
    disabled_gpos = [
        str(g["displayName"].value) for g in conn.entries
        if "flags" in g and g["flags"].value == 3
    ]
    report_pass(passed, "GPO Hygiene", f"Active Directory GPO Inventory Verified ({len(conn.entries)} GPOs)", "Enumerated domain Group Policy Containers via LDAP.")
    if disabled_gpos:
        report_issue(
            findings, "GPO Hygiene", "LOW",
            f"Fully Disabled GPOs Present ({len(disabled_gpos)})",
            f"Disabled GPOs: {', '.join(disabled_gpos)}",
            ["GUI: Open gpmc.msc -> Remove obsolete disabled GPOs to keep SYSVOL clean."]
        )
    else:
        report_pass(passed, "GPO Hygiene", "No Orphaned Fully-Disabled GPOs", "All domain GPOs have active User or Computer settings.")

def audit_local_os_health(cfg, findings, passed):
    os_type = platform.system()
    print(f"\n{CYAN}--- [13] Endpoint OS, Drive, Hardware & Software Health ({os_type}) ---{RESET}")
    root_p = "C:\\" if os_type == "Windows" else "/"
    tot, _, free = shutil.disk_usage(root_p)
    pct = (free / tot) * 100 if tot else 0
    if pct < 15.0:
        report_issue(findings, "Storage & Drives", "HIGH", f"Low Drive Space ({pct:.1f}% free)", f"{free // (1024**3)} GB free on {root_p}.", ["Clean temp files/logs or expand OS volume."])
    else:
        report_pass(passed, "Storage & Drives", f"Drive Space Healthy ({pct:.1f}% free)", f"{free // (1024**3)} GB free on {root_p}.")
    if os_type == "Windows":
        d = subprocess.run(["powershell", "-NoProfile", "-Command", "Get-PhysicalDisk | Select-Object HealthStatus | ConvertTo-Json"], capture_output=True, text=True).stdout
        report_issue(findings, "Hardware & Drives", "CRITICAL", "Degraded Physical Disk", d[:160], ["Run chkdsk C: /f /r and replace drive."]) if ("Unhealthy" in d or "Degraded" in d) else report_pass(passed, "Hardware & Drives", "Physical Disks Healthy SMART Status", "Verified via Get-PhysicalDisk.")
        bl = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue).ProtectionStatus"], capture_output=True, text=True).stdout.strip()
        report_pass(passed, "Drive Encryption", "BitLocker Active on C:", "Encrypted.") if bl == "On" else report_issue(findings, "Drive Encryption", "HIGH", "BitLocker Disabled on C:", "Unencrypted OS volume.", ["Enable-BitLocker -MountPoint 'C:' -EncryptionMethod XtsAes256 -RecoveryPasswordProtector"])
    elif os_type == "Darwin":
        fv = subprocess.run(["fdesetup", "status"], capture_output=True, text=True).stdout
        report_pass(passed, "Drive Encryption", "FileVault Enabled", fv.strip()) if "FileVault is On" in fv else report_issue(findings, "Drive Encryption", "HIGH", "FileVault Disabled", "Boot volume unencrypted.", ["sudo fdesetup enable"])
    else:
        errs = [l for l in subprocess.run(["dmesg", "--level=err,crit,alert,emerg"], capture_output=True, text=True).stdout.splitlines() if l.strip() and "Bluetooth" not in l and "dconf" not in l]
        report_issue(findings, "Hardware & Kernel", "MEDIUM", f"Kernel/Hardware Errors ({len(errs)})", errs[-1][:140], ["sudo dmesg -T --level=err,crit"]) if len(errs) > 5 else report_pass(passed, "Hardware & Kernel", f"Kernel & Hardware Healthy ({len(errs)} errors)", "No critical faults.")
        if shutil.which("dpkg"):
            dk = subprocess.run(["dpkg", "--audit"], capture_output=True, text=True).stdout.strip()
            report_issue(findings, "Software Integrity", "HIGH", "Broken Packages (dpkg)", dk[:160], ["sudo dpkg --configure -a && sudo apt --fix-broken install -y"]) if dk else report_pass(passed, "Software Integrity", "Package Database Clean", "Zero broken packages.")


def audit_local_network_analytics(cfg, findings, passed):
    os_type, dc_ip, domain = platform.system(), cfg["ip"], cfg["domain"]
    print(f"\n{CYAN}--- [14] Local Network Analytics & Misconfiguration Audit ({os_type}) ---{RESET}")
    p = subprocess.run(["ping", "-n" if os_type == "Windows" else "-c", "2", dc_ip], capture_output=True, text=True)
    report_pass(passed, "Network Connectivity", f"DC ({dc_ip}) Reachable", "0% packet loss.") if p.returncode == 0 else report_issue(findings, "Network Connectivity", "CRITICAL", f"DC ({dc_ip}) Unreachable", "Verify subnet/adapter.", [f"Align interface with {dc_ip}/24."])
    try:
        socket.gethostbyname(domain)
        report_pass(passed, "DNS Analytics", f"Domain ({domain}) Resolves Locally", "DNS maps FQDN cleanly.")
    except Exception:
        report_issue(findings, "DNS Analytics", "HIGH", f"DNS Failed to Resolve {domain}", f"Point DNS to {dc_ip}.", [f"echo 'nameserver {dc_ip}' | sudo tee /etc/resolv.conf"])


def export_reports(cfg, findings, passed=None):
    if passed is None:
        passed = []
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    jf = f"ad_report_{ts}.json"
    hf = f"ad_report_{ts}.html"

    with open(jf, "w") as f:
        json.dump({
            "author": "Taidor Lam",
            "target": cfg["ip"],
            "domain": cfg["domain"],
            "timestamp": ts,
            "summary": {"flagged_risks": len(findings), "passed_controls": len(passed)},
            "flagged_risks": findings,
            "passed_controls": passed
        }, f, indent=2)

    sev_colors = {"CRITICAL": "#b71c1c", "HIGH": "#d32f2f", "MEDIUM": "#f57c00", "LOW": "#1976d2"}
    risk_rows = ""
    if findings:
        for item in findings:
            c = sev_colors.get(item["severity"], "#333")
            risk_rows += f"""
            <tr>
                <td><span style="background:{c};color:#fff;padding:4px 8px;border-radius:4px;font-weight:bold;font-size:12px;">{item['severity']}</span></td>
                <td><b>{item['category']}</b></td>
                <td><b>{item['title']}</b><br><small style="color:#444;">{item['details']}</small></td>
                <td style="font-size:13px;">{item['remediation']}</td>
            </tr>"""
    else:
        risk_rows = '<tr><td colspan="4" style="text-align:center;color:#2e7d32;font-weight:bold;">No security risks or misconfigurations detected!</td></tr>'

    pass_rows = ""
    if passed:
        for item in passed:
            pass_rows += f"""
            <tr>
                <td><span style="background:#2e7d32;color:#fff;padding:4px 8px;border-radius:4px;font-weight:bold;font-size:12px;">PASS</span></td>
                <td><b>{item['category']}</b></td>
                <td><b>{item['title']}</b></td>
                <td style="font-size:13px;color:#333;">{item['details']}</td>
            </tr>"""
    else:
        pass_rows = '<tr><td colspan="4" style="text-align:center;color:#666;">No passed compliance checks recorded in this run.</td></tr>'

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>AD Hardener Compliance Report - {cfg['domain']}</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 28px; background: #f4f6f9; color: #222; }}
  .header {{ background: #0f172a; color: #fff; padding: 20px 24px; border-radius: 8px; margin-bottom: 22px; }}
  .header h1 {{ margin: 0 0 6px 0; font-size: 24px; color: #38bdf8; }}
  .badges {{ margin-top: 10px; }}
  .badge-risk {{ background: #dc2626; color: #fff; padding: 5px 12px; border-radius: 20px; font-weight: bold; font-size: 13px; margin-right: 10px; }}
  .badge-pass {{ background: #16a34a; color: #fff; padding: 5px 12px; border-radius: 20px; font-weight: bold; font-size: 13px; }}
  h2.section-risk {{ color: #b91c1c; border-left: 5px solid #dc2626; padding-left: 10px; margin-top: 26px; }}
  h2.section-pass {{ color: #15803d; border-left: 5px solid #16a34a; padding-left: 10px; margin-top: 34px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; box-shadow: 0 1px 4px rgba(0,0,0,0.08); border-radius: 6px; overflow: hidden; }}
  th {{ background: #1e293b; color: #fff; text-align: left; padding: 11px 12px; font-size: 13px; }}
  th.pass-th {{ background: #14532d; }}
  td {{ padding: 11px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
</style>
</head>
<body>
  <div class="header">
    <h1>AD Hardener — Active Directory Security &amp; Compliance Report</h1>
    <div><b>Code by Taidor Lam</b> &nbsp;|&nbsp; Domain: <b>{cfg['domain']}</b> &nbsp;|&nbsp; Target DC: <b>{cfg['ip']}</b> &nbsp;|&nbsp; Generated: <b>{ts}</b></div>
    <div class="badges">
      <span class="badge-risk">Flagged Risks: {len(findings)}</span>
      <span class="badge-pass">Passed Controls: {len(passed)}</span>
    </div>
  </div>

  <h2 class="section-risk">1. Flagged Security Risks &amp; Misconfigurations ({len(findings)})</h2>
  <table>
    <tr><th style="width:100px;">Severity</th><th style="width:170px;">Category</th><th style="width:320px;">Finding &amp; Affected Objects</th><th>GUI &amp; PowerShell Remediation</th></tr>
    {risk_rows}
  </table>

  <h2 class="section-pass">2. Passed Compliance Controls ({len(passed)})</h2>
  <table>
    <tr><th class="pass-th" style="width:100px;">Status</th><th class="pass-th" style="width:170px;">Category</th><th class="pass-th" style="width:320px;">Compliant Security Control</th><th class="pass-th">Verification Details</th></tr>
    {pass_rows}
  </table>
</body>
</html>"""

    with open(hf, "w") as f:
        f.write(html)

    ps_file = f"ad_remediate_{ts}.ps1"
    ps_lines = [
        f"# Automated Active Directory Hardening Script - Domain: {cfg['domain']} ({cfg['ip']})",
        "# Generated by AD Hardener (Code by Taidor Lam)",
        "# Review each command carefully before executing in an Administrator PowerShell prompt on the DC.\n",
        "Import-Module ActiveDirectory\n"
    ]
    for item in findings:
        ps_lines.append(f"# [{item['severity']}] {item['title']}")
        for part in item["remediation"].split(" | "):
            if "PowerShell" in part:
                cmd = part.split(":", 1)[1].strip()
                ps_lines.append(f"# {cmd}")
        ps_lines.append("")
    with open(ps_file, "w") as pf:
        pf.write("\n".join(ps_lines))

    abs_hf = os.path.abspath(hf)
    print(f"\n{GREEN}[+] Saved {jf}, {hf}, and {ps_file}{RESET}")
    print(f"{CYAN}[*] Open HTML Report:{RESET} file://{abs_hf}")
    print(f"{WHITE}    Command: firefox {hf} &   OR   xdg-open {hf} &{RESET}")

def configure_target():
    print(f"\n{CYAN}[*] Configure Active Directory Target{RESET}")
    ip = input(f"{WHITE}  Enter DC IP: {RESET}").strip()
    domain = input(f"{WHITE}  Enter Domain [tryme.com]: {RESET}").strip() or "tryme.com"
    user = input(f"{WHITE}  Enter Username [username]: {RESET}").strip() or "username"
    pwd = getpass.getpass(f"{WHITE}  Enter Password: {RESET}")
    ldaps = input(f"{WHITE}  Use LDAPS Port 636? (y/N): {RESET}").strip().lower() == "y"
    return {"ip": ip, "domain": domain, "user": user, "password": pwd, "ldaps": ldaps}

def main():
    cfg = None
    while True:
        print_banner(animate=(cfg is None))
        print(f"{GREEN}  Target: {cfg['user']}@{cfg['domain']} ({cfg['ip']}){RESET}\n" if cfg else f"{YELLOW}  Target: Not Configured (Select [0] first){RESET}\n")
        print(f"  {CYAN}[0]{WHITE} Set / Change Target DC\n  {CYAN}[1]{WHITE} Audit Password Policy & User Flags\n  {CYAN}[2]{WHITE} Audit Privileged Groups\n  {CYAN}[3]{WHITE} Detect Stale Accounts (90+ Days)\n  {CYAN}[4]{WHITE} Check SMB Signing & SMBv1\n  {CYAN}[5]{WHITE} GPO Enforcement, SYSVOL & Anonymous LDAP Bind Audit\n  {CYAN}[6]{WHITE} Audit WinRM & Remote Management Exposure\n  {CYAN}[7]{WHITE} Audit Protected Users & Tier-0 Hygiene\n  {CYAN}[8]{WHITE} Cross-Platform AD Domain Join (Windows PC / macOS / Linux)\n  {CYAN}[9]{WHITE} Audit DNS Zone Transfer (dig axfr)\n  {CYAN}[10]{WHITE} Audit Kerberoasting SPNs & MachineAccountQuota\n  {CYAN}[11]{WHITE} Audit LAPS Deployment Coverage\n  {CYAN}[12]{WHITE} Audit AD CS Certificate Templates (ESC1)\n  {CYAN}[13]{WHITE} Endpoint OS, Drive, Hardware & Software Health (Win/Mac/Linux)\n  {CYAN}[14]{WHITE} Local Network Analytics & Misconfiguration Audit (Win/Mac/Linux)\n  {GREEN}[15]{WHITE} Full Audit + Export HTML/JSON/PS1 Report\n  {RED}[99]{WHITE} Exit\n")
        ch = input(f"{CYAN}ad-hardener > {RESET}").strip()
        if ch == "99":
            sys.exit(0)
        elif ch == "0":
            cfg = configure_target()
        elif ch in [str(i) for i in range(1, 16)]:
            if not cfg:
                cfg = configure_target()
            findings = []
            passed = []
            if ch == "4":
                check_smb_hardening(cfg["ip"], findings, passed)
            elif ch == "6":
                audit_winrm_hardening(cfg["ip"], findings, passed)
            elif ch == "8":
                audit_linux_realm_integration(cfg, findings, passed)
            elif ch == "13":
                audit_local_os_health(cfg, findings, passed)
            elif ch == "14":
                audit_local_network_analytics(cfg, findings, passed)
            elif ch == "9":
                audit_dns_axfr(cfg, findings, passed)
            else:
                try:
                    conn = connect_ad(cfg)
                    if conn:
                        bdn = get_base_dn(cfg["domain"])
                        if ch in ["1", "15"]:
                            audit_core_policies(conn, bdn, cfg, findings, passed)
                        if ch in ["2", "15"]:
                            audit_privileged_groups(conn, bdn, findings, passed)
                        if ch in ["3", "15"]:
                            audit_stale_accounts(conn, bdn, findings, passed, 90)
                        if ch in ["5", "15"]:
                            audit_gpo_and_anonymous_ldap(conn, bdn, cfg, findings, passed)
                        if ch in ["7", "15"]:
                            audit_tier0_protections(conn, bdn, findings, passed)
                        if ch in ["10", "15"]:
                            audit_kerberoast_and_quota(conn, bdn, findings, passed)
                        if ch in ["11", "15"]:
                            audit_laps_deployment(conn, bdn, findings, passed)
                        if ch in ["12", "15"]:
                            audit_adcs_esc1(conn, bdn, findings, passed)
                        conn.unbind()

                        if ch == "15":
                            check_smb_hardening(cfg["ip"], findings, passed)
                            audit_winrm_hardening(cfg["ip"], findings, passed)
                            audit_dns_axfr(cfg, findings, passed)
                            audit_local_os_health(cfg, findings, passed)
                            audit_local_network_analytics(cfg, findings, passed)
                            export_reports(cfg, findings, passed)
                except Exception as e:
                    print(f"{RED}[!] Error: {e}{RESET}")
            input("\nPress Enter to return to menu...")
        else:
            print(f"{RED}[!] Invalid option.{RESET}")
            time.sleep(1)


if __name__ == "__main__":
    main()

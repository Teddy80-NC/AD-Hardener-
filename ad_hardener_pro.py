import os, json, socket, datetime
from pro_license import get_encrypted_audit_dir

ESC_RULES = {
    "ESC1": ("Enrollee Supplies Subject + Client Auth EKU", "High", "Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT (0x1) on template."),
    "ESC2": ("Any Purpose (2.5.29.37.0) or SubCA EKU Enabled", "High", "Restrict EKUs strictly to Server/Client Authentication."),
    "ESC3": ("Certificate Request Agent (1.3.6.1.4.1.311.20.2.1)", "High", "Require manager approval and restrict enrollment permissions."),
    "ESC4": ("Over-Permissive Template ACLs (WriteDacl/WriteOwner)", "Critical", "Remove WriteProperty/WriteDacl for Domain Users/Authenticated Users."),
    "ESC8": ("AD CS HTTP Web Enrollment (/certsrv/) Exposed", "Critical", "Enforce HTTPS with Extended Protection for Authentication (EPA) or disable HTTP."),
}

def audit_esc1_to_esc8(dc_ip: str = "", templates: list = None) -> list:
    findings = []
    for tpl in (templates or []):
        name = tpl.get("name", "UnknownTemplate")
        flags = int(tpl.get("msPKI-Certificate-Name-Flag", 0))
        ekus = tpl.get("pKIExtendedKeyUsage", [])
        if flags & 0x1:
            findings.append({"id": "ESC1", "target": name, "severity": ESC_RULES["ESC1"][1], "detail": ESC_RULES["ESC1"][0], "fix": ESC_RULES["ESC1"][2]})
        if not ekus or "2.5.29.37.0" in ekus:
            findings.append({"id": "ESC2", "target": name, "severity": ESC_RULES["ESC2"][1], "detail": ESC_RULES["ESC2"][0], "fix": ESC_RULES["ESC2"][2]})
        if "1.3.6.1.4.1.311.20.2.1" in ekus:
            findings.append({"id": "ESC3", "target": name, "severity": ESC_RULES["ESC3"][1], "detail": ESC_RULES["ESC3"][0], "fix": ESC_RULES["ESC3"][2]})
        if tpl.get("weak_acl", False):
            findings.append({"id": "ESC4", "target": name, "severity": ESC_RULES["ESC4"][1], "detail": ESC_RULES["ESC4"][0], "fix": ESC_RULES["ESC4"][2]})
    if dc_ip:
        try:
            with socket.create_connection((dc_ip, 80), timeout=1.5) as s:
                s.sendall(b"HEAD /certsrv/ HTTP/1.0\r\nHost: " + dc_ip.encode() + b"\r\n\r\n")
                resp = s.recv(256).decode(errors="ignore")
                if "200" in resp or "401" in resp:
                    findings.append({"id": "ESC8", "target": f"http://{dc_ip}/certsrv/", "severity": ESC_RULES["ESC8"][1], "detail": ESC_RULES["ESC8"][0], "fix": ESC_RULES["ESC8"][2]})
        except Exception:
            pass
    return findings

def compute_baseline_drift(current_snapshot: dict) -> dict:
    out_dir = get_encrypted_audit_dir()
    base_file = os.path.join(out_dir, "baseline_latest.json")
    drift = {"new_domain_admins": [], "new_spns": [], "new_esc_findings": [], "baseline_existed": False}
    if os.path.exists(base_file):
        try:
            prev = json.loads(open(base_file, encoding="utf-8").read())
            drift["baseline_existed"] = True
            drift["new_domain_admins"] = sorted(list(set(current_snapshot.get("domain_admins", [])) - set(prev.get("domain_admins", []))))
            drift["new_spns"] = sorted(list(set(current_snapshot.get("spns", [])) - set(prev.get("spns", []))))
            prev_esc = {f"{x['id']}:{x['target']}" for x in prev.get("esc_findings", [])}
            curr_esc = {f"{x['id']}:{x['target']}" for x in current_snapshot.get("esc_findings", [])}
            drift["new_esc_findings"] = sorted(list(curr_esc - prev_esc))
        except Exception:
            pass
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    snap_path = os.path.join(out_dir, f"aegisvault_ad_audit_{ts}.json")
    open(snap_path, "w", encoding="utf-8").write(json.dumps(current_snapshot, indent=2))
    open(base_file, "w", encoding="utf-8").write(json.dumps(current_snapshot, indent=2))
    drift["saved_to"] = snap_path
    return drift

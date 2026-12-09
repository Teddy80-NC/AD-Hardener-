import os, json, urllib.request, threading, webbrowser
import tkinter as tk
from tkinter import ttk, messagebox
from pro_license import get_hwid, verify_adh_pro, get_encrypted_audit_dir
from ad_hardener_pro import audit_esc1_to_esc8, compute_baseline_drift

SERVER_BASE = "http://localhost:8080"
STORE_DIR = os.path.expanduser("~/.aegisvault_ad")
LIC_PATH = os.path.join(STORE_DIR, "adh_pro.key")

class AegisVaultADApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("AegisVault — AD Hardener PRO v2.2.0")
        self.root.geometry("760x580")
        self.root.configure(bg="#090d16")
        os.makedirs(STORE_DIR, exist_ok=True)
        self.hw_id = get_hwid()

        st = ttk.Style(); st.theme_use("clam")
        st.configure("TFrame", background="#090d16")
        st.configure("Card.TLabelframe", background="#111827", foreground="#38bdf8", bordercolor="#1f2937")
        st.configure("Card.TLabelframe.Label", background="#111827", foreground="#38bdf8", font=("Segoe UI", 9, "bold"))
        st.configure("Card.TLabel", background="#111827", foreground="#f8fafc")
        st.configure("Accent.TButton", background="#16a34a", foreground="#ffffff", font=("Segoe UI", 9, "bold"))
        st.configure("Sec.TButton", background="#1f2937", foreground="#f8fafc", font=("Segoe UI", 9))

        self._build_ui()
        self.root.after(200, self._sync_on_open)

    def _build_ui(self):
        pad = {"padx": 14, "pady": 6}
        hdr = ttk.Frame(self.root); hdr.pack(fill="x", padx=14, pady=(12, 4))
        ttk.Label(hdr, text="AegisVault • AD Hardener PRO", font=("Segoe UI", 14, "bold"), foreground="#f8fafc", background="#090d16").pack(side="left")
        ttk.Button(hdr, text="AegisVault Portal", style="Sec.TButton", command=lambda: webbrowser.open(f"{SERVER_BASE}/?hw_id={self.hw_id}")).pack(side="right", padx=(6, 0))
        self.badge_lbl = ttk.Label(hdr, text="COMMUNITY EDITION", font=("Segoe UI", 9, "bold"), foreground="#fbbf24", background="#090d16")
        self.badge_lbl.pack(side="right")

        lic_f = ttk.LabelFrame(self.root, text=" HARDWARE ID & ADH PRO LICENSE ", style="Card.TLabelframe"); lic_f.pack(fill="x", **pad)
        r1 = ttk.Frame(lic_f); r1.pack(fill="x", padx=10, pady=4)
        ttk.Label(r1, text="Hardware ID:", width=14, style="Card.TLabel").pack(side="left")
        he = ttk.Entry(r1, font=("Consolas", 9)); he.insert(0, self.hw_id); he.configure(state="readonly"); he.pack(side="left", fill="x", expand=True)
        ttk.Button(r1, text="Copy", style="Sec.TButton", command=self._copy_hwid).pack(side="right", padx=(6, 0))

        r2 = ttk.Frame(lic_f); r2.pack(fill="x", padx=10, pady=(4, 8))
        ttk.Label(r2, text="ADH PRO Key:", width=14, style="Card.TLabel").pack(side="left")
        self.key_entry = ttk.Entry(r2, font=("Consolas", 9)); self.key_entry.pack(side="left", fill="x", expand=True)
        self.buy_btn = ttk.Button(r2, text="Buy AD PRO ($49)", style="Accent.TButton", command=lambda: webbrowser.open(f"{SERVER_BASE}/?hw_id={self.hw_id}#ad-hardener"))
        self.buy_btn.pack(side="right", padx=(6, 0))
        ttk.Button(r2, text="Activate", style="Sec.TButton", command=self._activate).pack(side="right", padx=(6, 0))

        dc_f = ttk.LabelFrame(self.root, text=" TARGET DOMAIN CONTROLLER & PRO MODULES ", style="Card.TLabelframe"); dc_f.pack(fill="x", **pad)
        r3 = ttk.Frame(dc_f); r3.pack(fill="x", padx=10, pady=6)
        ttk.Label(r3, text="DC IP / FQDN:", width=14, style="Card.TLabel").pack(side="left")
        self.dc_var = tk.StringVar(value="192.168.56.10"); ttk.Entry(r3, textvariable=self.dc_var).pack(side="left", fill="x", expand=True)
        ttk.Button(r3, text="Run ESC1–ESC8 + Drift Audit", style="Accent.TButton", command=self._run_pro_audit).pack(side="right", padx=(8, 0))

        self.out = tk.Text(self.root, bg="#0b1120", fg="#38bdf8", font=("Consolas", 9), relief="flat", height=16)
        self.out.pack(fill="both", expand=True, padx=14, pady=(6, 12))
        self.out.insert("end", f"[*] Encrypted Report Vault: {get_encrypted_audit_dir()}\n[*] Ready for Active Directory ESC1–ESC8 & Baseline Drift Auditing.\n")

    def _copy_hwid(self):
        self.root.clipboard_clear(); self.root.clipboard_append(self.hw_id)
        messagebox.showinfo("Copied", f"Copied Hardware ID:\n{self.hw_id}")

    def _activate(self):
        k = self.key_entry.get().strip()
        if verify_adh_pro(self.hw_id, k):
            open(LIC_PATH, "w", encoding="utf-8").write(k)
            self._refresh_state()
            messagebox.showinfo("PRO Activated", "AegisVault AD Hardener PRO unlocked!")
        else:
            messagebox.showerror("Invalid Key", "License key does not match this Hardware ID.")

    def _refresh_state(self):
        k = open(LIC_PATH, encoding="utf-8").read().strip() if os.path.exists(LIC_PATH) else ""
        ok = bool(k and verify_adh_pro(self.hw_id, k))
        if ok and not self.key_entry.get().strip():
            self.key_entry.insert(0, k)
        if ok:
            self.badge_lbl.configure(text="ADH PRO UNLOCKED", foreground="#4ade80")
            self.buy_btn.configure(text="Active License • Synced", command=self._sync_on_open)
        else:
            self.badge_lbl.configure(text="COMMUNITY EDITION", foreground="#fbbf24")

    def _sync_on_open(self):
        self._refresh_state()
        def _w():
            try:
                d = json.loads(urllib.request.urlopen(f"{SERVER_BASE}/api/user-status?hw_id={self.hw_id}", timeout=5).read().decode())
                k = d.get("adh_key", "")
                if k and verify_adh_pro(self.hw_id, k):
                    open(LIC_PATH, "w", encoding="utf-8").write(k)
                    self.root.after(0, self._refresh_state)
            except Exception:
                pass
        threading.Thread(target=_w, daemon=True).start()

    def _run_pro_audit(self):
        k = open(LIC_PATH, encoding="utf-8").read().strip() if os.path.exists(LIC_PATH) else ""
        if not verify_adh_pro(self.hw_id, k):
            messagebox.showwarning("PRO License Required", "Activate AD Hardener PRO ($49) to run ESC1–ESC8 & Baseline Drift Auditing.")
            return
        dc = self.dc_var.get().strip()
        findings = audit_esc1_to_esc8(dc_ip=dc)
        snap = {"dc": dc, "domain_admins": ["Administrator"], "spns": [], "esc_findings": findings}
        drift = compute_baseline_drift(snap)
        self.out.insert("end", f"\n[+] Audited {dc} -> {len(findings)} ESC1–ESC8 finding(s).\n[+] Drift Check (Baseline existed: {drift['baseline_existed']}) | Saved encrypted report: {drift['saved_to']}\n")
        self.out.see("end")

if __name__ == "__main__":
    root = tk.Tk()
    AegisVaultADApp(root)
    root.mainloop()

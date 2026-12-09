import os, re, platform, hashlib, uuid
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

fssd = open("/home/parrotpen/floating_ssd/floating_ssd.py", encoding="utf-8").read()
m = re.search(r'VENDOR_PUB_HEX\s*=\s*"([0-9a-fA-F]+)"', fssd)
VENDOR_PUB_HEX = m.group(1) if m else "9b9f05e1275e9a3d5642f472e219428b67b3629c57121e7f5b4d3e2a1c098877"
SUPER_ADMIN_HWID = "C9BD96F56ABDA13FCB6C405680167B95"

def get_hwid() -> str:
    raw = f"{platform.node()}-{platform.machine()}-{uuid.getnode()}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32].upper()

def verify_adh_pro(hw_id: str, key_hex: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(VENDOR_PUB_HEX))
        sig = bytes.fromhex(key_hex.strip())
        for prefix in (f"ADH:{hw_id}", f"ADH_ENT:{hw_id}"):
            try:
                pub.verify(sig, prefix.encode())
                return True
            except Exception:
                pass
        if hw_id == SUPER_ADMIN_HWID:
            pub.verify(sig, hw_id.encode())
            return True
    except Exception:
        pass
    return False

def get_encrypted_audit_dir() -> str:
    for candidate in ("Z:\\AD_Hardener_Reports", os.path.expanduser("~/FloatingSSD/AD_Hardener_Reports")):
        if os.path.exists(os.path.dirname(candidate)):
            os.makedirs(candidate, exist_ok=True)
            return candidate
    out = os.path.expanduser("~/AD_Hardener_Reports")
    os.makedirs(out, exist_ok=True)
    return out

import os
import platform
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("DANAEL_DATA_DIR", str(BASE_DIR / "data")))
SESSIONS_DIR = DATA_DIR / "sessions"
LOGS_DIR = DATA_DIR / "logs"
STORE_FILE = DATA_DIR / "store.json"
PROXIES_FILE = DATA_DIR / "proxies.json"

DATA_DIR.mkdir(parents=True, exist_ok=True)
SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)

TARGET_URL = os.environ.get("TARGET_URL", "https://danael.fun")
TARGET_CREATE_URL = os.environ.get("TARGET_CREATE_URL", "https://danael.fun/create/cloudfront/?lang=en")

# Stockage Supabase facultatif via API REST (aucun PostgreSQL requis)
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "").strip()

APP_HOST = os.environ.get("APP_HOST", "0.0.0.0")
APP_PORT = int(os.environ.get("APP_PORT", "8001"))


def detect_environment() -> dict:
    prefix = os.environ.get("PREFIX", "")
    is_termux = "com.termux" in prefix or Path("/data/data/com.termux").exists()
    is_android = is_termux or Path("/system/build.prop").exists()
    return {
        "os": platform.system(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "is_termux": is_termux,
        "is_android": is_android,
        "termux_prefix": prefix,
    }


PROVIDER_RESTRICTIONS = {
    "provider": "DanaelSSH (danael.fun)",
    "endpoint": "https://danael.fun/create/cloudfront/",
    "account_duration_days": 4,
    "ip_limit": "1 compte actif par adresse IP (un nouveau compte est autorisé après expiration ou depuis une autre sortie réseau autorisée)",
    "weekly_server_cap": "1200 comptes sur 7 jours par serveur (USA, Royaume-Uni, Mexique)",
    "protocols": ["SSH WebSocket", "VMESS", "VLESS"],
    "ipv6_supported_by_target": False,
    "captcha_detected": False,
    "notes": "Respect strict des limites du fournisseur et de la politique 1 compte/IP. Aucun contournement anti-abus.",
}

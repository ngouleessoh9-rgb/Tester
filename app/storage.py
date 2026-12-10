import html
import json
import re
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from app.config import PROXIES_FILE, SESSIONS_DIR, STORE_FILE, SUPABASE_KEY, SUPABASE_URL


DEFAULT_STORE: Dict[str, Any] = {
    "next_id": {"session": 1, "operation": 1, "account": 1, "log": 1, "proxy": 1},
    "sessions": [],
    "operations": [],
    "accounts": [],
    "logs": [],
    "proxy_pool": [],
    "proxy_cursor": 0,
    "auto_pool": {
        "enabled": False,
        "interval_seconds": 300,
        "target_alive": 5,
        "max_candidates": 360,
        "last_run_at": None,
        "last_found_count": 0,
    },
    "ip_study": {"ran_at": None, "recommended_method": None, "results": []},
    "method_configs": {
        "http_proxy": "",
        "https_proxy": "",
        "socks5_proxy": "",
        "residential_proxy": "",
        "mobile_4g_5g_proxy": "",
        "rotation_proxy": "",
        "rotation_trigger_url": "",
        "extra_egress_proxies": [],
    },
    "supabase": {
        "url": SUPABASE_URL,
        "key": SUPABASE_KEY,
        "enabled": bool(SUPABASE_URL and SUPABASE_KEY),
        "last_sync_at": None,
        "last_sync_status": "Désactivé",
    },
}


def normalize_proxy_entry(raw: Any) -> Optional[Dict[str, Any]]:
    url = ""
    label = ""
    if isinstance(raw, str):
        line = raw.strip()
        if not line or line.startswith("#"):
            return None
        if "://" in line:
            url = line
        else:
            parts = line.split(":")
            if len(parts) == 2 and parts[1].isdigit():
                url = f"http://{parts[0]}:{parts[1]}"
            elif len(parts) == 4 and parts[1].isdigit():
                url = f"http://{parts[2]}:{parts[3]}@{parts[0]}:{parts[1]}"
            else:
                url = f"http://{line}"
    elif isinstance(raw, dict):
        label = str(raw.get("label") or raw.get("name") or "").strip()
        if raw.get("url"):
            url = str(raw["url"]).strip()
            if "://" not in url:
                url = f"http://{url}"
        elif raw.get("ip") and raw.get("port"):
            proto = str(raw.get("protocol") or raw.get("type") or "http").strip().lower()
            host = str(raw["ip"]).strip()
            port = str(raw["port"]).strip()
            user = str(raw.get("username") or raw.get("user") or "").strip()
            pwd = str(raw.get("password") or raw.get("pass") or "").strip()
            auth = f"{user}:{pwd}@" if user and pwd else ""
            url = f"{proto}://{auth}{host}:{port}"
        elif raw.get("host") and raw.get("port"):
            proto = str(raw.get("protocol") or "http").strip().lower()
            host = str(raw["host"]).strip()
            port = str(raw["port"]).strip()
            user = str(raw.get("username") or "").strip()
            pwd = str(raw.get("password") or "").strip()
            auth = f"{user}:{pwd}@" if user and pwd else ""
            url = f"{proto}://{auth}{host}:{port}"
    if not url:
        return None
    parsed = urlparse(url)
    if not parsed.hostname:
        return None
    scheme = (parsed.scheme or "http").lower()
    if scheme not in {"http", "https", "socks5", "socks5h", "socks4"}:
        return None
    host = parsed.hostname
    port = parsed.port or (443 if scheme == "https" else 1080 if scheme.startswith("socks") else 80)
    return {
        "url": url,
        "label": label or f"{host}:{port}",
        "protocol": scheme,
        "host": host,
        "port": port,
    }


def parse_proxies_input(raw_text: str) -> List[Dict[str, Any]]:
    txt = (raw_text or "").strip()
    if not txt:
        return []
    entries: List[Dict[str, Any]] = []
    if txt.startswith("[") or txt.startswith("{"):
        try:
            loaded = json.loads(txt)
            items = loaded if isinstance(loaded, list) else loaded.get("proxies", [loaded])
            for item in items:
                norm = normalize_proxy_entry(item)
                if norm:
                    entries.append(norm)
            return entries
        except Exception:
            pass

    for line in txt.splitlines():
        for chunk in line.split(","):
            norm = normalize_proxy_entry(chunk)
            if norm:
                entries.append(norm)
    return entries


class JsonStorageManager:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._data: Dict[str, Any] = {}
        self._load_or_init()

    def _load_or_init(self) -> None:
        with self._lock:
            if STORE_FILE.exists():
                try:
                    raw = json.loads(STORE_FILE.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        self._data = raw
                except Exception:
                    self._data = {}

            for k, v in DEFAULT_STORE.items():
                if k not in self._data:
                    self._data[k] = json.loads(json.dumps(v))
            if "proxy" not in self._data["next_id"]:
                self._data["next_id"]["proxy"] = len(self._data.get("proxy_pool", [])) + 1

            # Sync with data/proxies.json if file exists and store pool is empty
            if PROXIES_FILE.exists() and not self._data.get("proxy_pool"):
                try:
                    file_items = json.loads(PROXIES_FILE.read_text(encoding="utf-8"))
                    if isinstance(file_items, list):
                        for item in file_items:
                            norm = normalize_proxy_entry(item)
                            if norm:
                                self._add_proxy_locked(norm)
                except Exception:
                    pass
            elif not PROXIES_FILE.exists():
                self._write_proxies_file_locked()

            if not self._data["sessions"]:
                self._create_session_locked(
                    name="Session Principale (Direct)",
                    method_type="direct_ipv4",
                    proxy_url="",
                    local_address="",
                    rotation_url="",
                    notes="Session réseau directe isolée par défaut.",
                )
            else:
                for s in self._data["sessions"]:
                    self._ensure_session_files_locked(s)

            self._enrich_accounts_and_proxies_locked()
            self._save_locked()

    def _enrich_accounts_and_proxies_locked(self) -> None:
        used_ips = set()
        for acc in self._data.get("accounts", []):
            raw = html.unescape(acc.get("raw_response") or "")
            if raw:
                if not acc.get("uuid"):
                    um = re.search(
                        r"(?:UUID(?:\s*·\s*V2RAY)?)\s*:?\s*([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
                        raw,
                        re.IGNORECASE,
                    )
                    if um:
                        acc["uuid"] = um.group(1)
                vmesses = list(dict.fromkeys(re.findall(r"vmess://[A-Za-z0-9+/=_-]+", raw)))
                vlesses = list(dict.fromkeys(re.findall(r"vless://[^\s\"'<>]+", raw)))
                if vmesses:
                    acc["vmess_ws_uri"] = vmesses[0]
                    acc["vmess_wss_uri"] = vmesses[1] if len(vmesses) >= 2 else vmesses[0]
                    acc["vmess_uri"] = acc["vmess_wss_uri"]
                if vlesses:
                    acc["vless_ws_uri"] = vlesses[0]
                    acc["vless_wss_uri"] = vlesses[1] if len(vlesses) >= 2 else vlesses[0]
                    acc["vless_uri"] = acc["vless_wss_uri"]
                if acc.get("port") in ("80", "443", "80/443", "443, 80"):
                    acc["port"] = "80 / 443"
            if acc.get("vless_uri"):
                acc["vless_uri"] = html.unescape(acc["vless_uri"])
            if acc.get("ssh_payload"):
                acc["ssh_payload"] = re.sub(r"\s*Copy configuration\s*$", "", acc["ssh_payload"], flags=re.IGNORECASE).strip()
            acc.setdefault("uuid", "")
            acc.setdefault("vmess_ws_uri", acc.get("vmess_uri", ""))
            acc.setdefault("vmess_wss_uri", acc.get("vmess_uri", ""))
            acc.setdefault("vless_ws_uri", acc.get("vless_uri", ""))
            acc.setdefault("vless_wss_uri", acc.get("vless_uri", ""))
            if acc.get("public_ip_used"):
                used_ips.add(acc["public_ip_used"])

        for p in self._data.get("proxy_pool", []):
            if int(p.get("accounts_created", 0)) >= 1 or (p.get("last_public_ip") in used_ips):
                p["restricted"] = True
                if p.get("status") == "Disponible":
                    p["status"] = "Utilisé (4j)"

    def _write_proxies_file_locked(self) -> None:
        PROXIES_FILE.parent.mkdir(parents=True, exist_ok=True)
        payload = [
            {
                "id": p["id"],
                "url": p["url"],
                "label": p["label"],
                "protocol": p["protocol"],
                "host": p["host"],
                "port": p["port"],
                "status": p.get("status", "Non testé"),
                "last_public_ip": p.get("last_public_ip", ""),
                "latency_ms": p.get("latency_ms"),
                "danael_reachable": p.get("danael_reachable"),
            }
            for p in self._data.get("proxy_pool", [])
        ]
        PROXIES_FILE.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        self._data["method_configs"]["extra_egress_proxies"] = [p["url"] for p in self._data.get("proxy_pool", [])]

    def _save_locked(self) -> None:
        STORE_FILE.parent.mkdir(parents=True, exist_ok=True)
        self._write_proxies_file_locked()
        tmp = STORE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._data, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(STORE_FILE)

    def _ensure_session_files_locked(self, session: Dict[str, Any]) -> None:
        sdir = Path(session["storage_dir"])
        sdir.mkdir(parents=True, exist_ok=True)
        cookies_path = sdir / "cookies.json"
        if not cookies_path.exists():
            cookies_path.write_text("[]", encoding="utf-8")
        history_path = sdir / "history.json"
        if not history_path.exists():
            history_path.write_text("[]", encoding="utf-8")
        meta_path = sdir / "session.json"
        meta_path.write_text(json.dumps(session, indent=2, ensure_ascii=False), encoding="utf-8")

    def _next_id_locked(self, kind: str) -> int:
        val = int(self._data["next_id"].get(kind, 1))
        self._data["next_id"][kind] = val + 1
        return val

    def _create_session_locked(
        self,
        name: str,
        method_type: str = "direct_ipv4",
        proxy_url: str = "",
        local_address: str = "",
        rotation_url: str = "",
        user_agent: str = "",
        notes: str = "",
    ) -> Dict[str, Any]:
        sid = self._next_id_locked("session")
        ts = time.time()
        sdir = SESSIONS_DIR / f"session_{sid}"
        session = {
            "id": sid,
            "name": name.strip(),
            "method_type": method_type.strip() or "direct_ipv4",
            "proxy_url": proxy_url.strip(),
            "local_address": local_address.strip(),
            "rotation_url": rotation_url.strip(),
            "user_agent": user_agent.strip(),
            "storage_dir": str(sdir),
            "cookies_file": str(sdir / "cookies.json"),
            "history_file": str(sdir / "history.json"),
            "connection_state": "Prêt",
            "last_public_ip": "",
            "last_latency_ms": None,
            "ip_verified_at": None,
            "notes": notes.strip(),
            "created_at": ts,
        }
        self._ensure_session_files_locked(session)
        self._data["sessions"].append(session)
        self._save_locked()
        return dict(session)

    def list_sessions(self) -> List[Dict[str, Any]]:
        with self._lock:
            accounts = self._data["accounts"]
            out = []
            for s in self._data["sessions"]:
                item = dict(s)
                item["accounts_count"] = sum(1 for a in accounts if a.get("session_id") == s["id"])
                cookies_path = Path(s["cookies_file"])
                try:
                    cookies = json.loads(cookies_path.read_text(encoding="utf-8")) if cookies_path.exists() else []
                    item["cookies_count"] = len(cookies)
                except Exception:
                    item["cookies_count"] = 0
                out.append(item)
            return out

    def get_session(self, session_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            for s in self._data["sessions"]:
                if s["id"] == session_id:
                    return dict(s)
            return None

    def create_session(
        self,
        name: str,
        method_type: str = "direct_ipv4",
        proxy_url: str = "",
        local_address: str = "",
        rotation_url: str = "",
        user_agent: str = "",
        notes: str = "",
    ) -> Dict[str, Any]:
        with self._lock:
            return self._create_session_locked(
                name=name,
                method_type=method_type,
                proxy_url=proxy_url,
                local_address=local_address,
                rotation_url=rotation_url,
                user_agent=user_agent,
                notes=notes,
            )

    def update_session(self, session_id: int, **fields: Any) -> Optional[Dict[str, Any]]:
        allowed = {
            "name", "method_type", "proxy_url", "local_address", "rotation_url",
            "connection_state", "last_public_ip", "last_latency_ms", "ip_verified_at", "notes",
        }
        with self._lock:
            for s in self._data["sessions"]:
                if s["id"] == session_id:
                    for k, v in fields.items():
                        if k in allowed:
                            s[k] = v
                    self._ensure_session_files_locked(s)
                    self._save_locked()
                    return dict(s)
            return None

    def delete_session(self, session_id: int) -> bool:
        with self._lock:
            if len(self._data["sessions"]) <= 1:
                return False
            before = len(self._data["sessions"])
            self._data["sessions"] = [s for s in self._data["sessions"] if s["id"] != session_id]
            changed = len(self._data["sessions"]) < before
            if changed:
                self._save_locked()
            return changed

    def load_session_cookies(self, session_id: int) -> httpx.Cookies:
        jar = httpx.Cookies()
        session = self.get_session(session_id)
        if not session:
            return jar
        cfile = Path(session["cookies_file"])
        if not cfile.exists():
            return jar
        try:
            items = json.loads(cfile.read_text(encoding="utf-8"))
            for item in items:
                jar.set(
                    name=item["name"],
                    value=item["value"],
                    domain=item.get("domain") or "",
                    path=item.get("path") or "/",
                )
        except Exception:
            pass
        return jar

    def save_session_cookies(self, session_id: int, jar: httpx.Cookies) -> None:
        session = self.get_session(session_id)
        if not session:
            return
        serialized = []
        for cookie in jar.jar:
            serialized.append(
                {
                    "name": cookie.name,
                    "value": cookie.value,
                    "domain": cookie.domain,
                    "path": cookie.path,
                    "expires": cookie.expires,
                }
            )
        Path(session["cookies_file"]).write_text(
            json.dumps(serialized, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def append_session_history(self, session_id: int, entry: Dict[str, Any]) -> None:
        session = self.get_session(session_id)
        if not session:
            return
        hfile = Path(session["history_file"])
        try:
            arr = json.loads(hfile.read_text(encoding="utf-8")) if hfile.exists() else []
        except Exception:
            arr = []
        arr.insert(0, {**entry, "ts": time.time()})
        hfile.write_text(json.dumps(arr[:100], indent=2, ensure_ascii=False), encoding="utf-8")

    def get_session_history(self, session_id: int) -> List[Dict[str, Any]]:
        session = self.get_session(session_id)
        if not session:
            return []
        hfile = Path(session["history_file"])
        try:
            return json.loads(hfile.read_text(encoding="utf-8")) if hfile.exists() else []
        except Exception:
            return []

    def create_operation(self, session_id: Optional[int], session_name: str, step: str = "Initialisation") -> int:
        with self._lock:
            op_id = self._next_id_locked("operation")
            op = {
                "id": op_id,
                "session_id": session_id,
                "session_name": session_name,
                "status": "running",
                "step": step,
                "method_type": "",
                "server_selected": "",
                "server_domain": "",
                "latency_ms": None,
                "mbps": None,
                "username": "",
                "public_ip": "",
                "error_message": "",
                "provider_notice": "",
                "started_at": time.time(),
                "finished_at": None,
            }
            self._data["operations"].insert(0, op)
            self._data["operations"] = self._data["operations"][:200]
            self._save_locked()
            return op_id

    def update_operation(self, operation_id: int, **fields: Any) -> None:
        allowed = {
            "status", "step", "method_type", "server_selected", "server_domain",
            "latency_ms", "mbps", "username", "public_ip", "error_message",
            "provider_notice", "finished_at",
        }
        with self._lock:
            for op in self._data["operations"]:
                if op["id"] == operation_id:
                    for k, v in fields.items():
                        if k in allowed:
                            op[k] = v
                    self._save_locked()
                    return

    def list_operations(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(o) for o in self._data["operations"][:limit]]

    def save_account(self, data: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            acc_id = self._next_id_locked("account")
            acc = {
                "id": acc_id,
                "operation_id": data.get("operation_id"),
                "session_id": data.get("session_id"),
                "session_name": data.get("session_name", ""),
                "method_type": data.get("method_type", "direct_ipv4"),
                "username": data["username"],
                "full_username": data["full_username"],
                "password": data["password"],
                "uuid": data.get("uuid", ""),
                "server_key": data["server_key"],
                "server_name": data["server_name"],
                "server_city": data.get("server_city", ""),
                "server_address": data["server_address"],
                "port": data.get("port", "80 / 443"),
                "protocol": data.get("protocol", "SSH WebSocket / VMESS / VLESS"),
                "ssh_payload": data.get("ssh_payload", ""),
                "vmess_uri": data.get("vmess_uri", ""),
                "vmess_ws_uri": data.get("vmess_ws_uri", data.get("vmess_uri", "")),
                "vmess_wss_uri": data.get("vmess_wss_uri", data.get("vmess_uri", "")),
                "vless_uri": data.get("vless_uri", ""),
                "vless_ws_uri": data.get("vless_ws_uri", data.get("vless_uri", "")),
                "vless_wss_uri": data.get("vless_wss_uri", data.get("vless_uri", "")),
                "raw_response": data.get("raw_response", ""),
                "expires_at": data.get("expires_at", ""),
                "public_ip_used": data.get("public_ip_used", ""),
                "created_at": time.time(),
            }
            self._data["accounts"].insert(0, acc)
            self._save_locked()
            return dict(acc)

    def list_accounts(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(a) for a in self._data["accounts"][:limit]]

    def delete_account(self, account_id: int) -> bool:
        with self._lock:
            before = len(self._data["accounts"])
            self._data["accounts"] = [a for a in self._data["accounts"] if a["id"] != account_id]
            changed = len(self._data["accounts"]) < before
            if changed:
                self._save_locked()
            return changed

    def add_log(self, level: str, message: str, operation_id: Optional[int] = None) -> Dict[str, Any]:
        with self._lock:
            log_id = self._next_id_locked("log")
            entry = {
                "id": log_id,
                "operation_id": operation_id,
                "level": level,
                "message": message,
                "created_at": time.time(),
            }
            self._data["logs"].append(entry)
            self._data["logs"] = self._data["logs"][-300:]
            self._save_locked()
            return dict(entry)

    def list_logs(self, limit: int = 150) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(l) for l in self._data["logs"][-limit:]]

    def save_ip_study(self, study: Dict[str, Any]) -> None:
        with self._lock:
            self._data["ip_study"] = study
            self._save_locked()

    def get_ip_study(self) -> Dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._data["ip_study"]))

    def get_method_configs(self) -> Dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._data["method_configs"]))

    def update_method_configs(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            for k in self._data["method_configs"]:
                if k in cfg:
                    self._data["method_configs"][k] = cfg[k]
            self._save_locked()
            return json.loads(json.dumps(self._data["method_configs"]))

    def get_supabase_config(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._data["supabase"])

    def update_supabase_config(self, url: str, key: str, enabled: bool) -> Dict[str, Any]:
        with self._lock:
            self._data["supabase"]["url"] = url.strip().rstrip("/")
            self._data["supabase"]["key"] = key.strip()
            self._data["supabase"]["enabled"] = bool(enabled and url.strip() and key.strip())
            self._save_locked()
            return dict(self._data["supabase"])

    async def sync_account_to_supabase(self, account: Dict[str, Any]) -> bool:
        cfg = self.get_supabase_config()
        if not cfg.get("enabled") or not cfg.get("url") or not cfg.get("key"):
            return False
        endpoint = f"{cfg['url']}/rest/v1/danael_accounts"
        headers = {
            "apikey": cfg["key"],
            "Authorization": f"Bearer {cfg['key']}",
            "Content-Type": "application/json",
            "Prefer": "return=minimal",
        }
        try:
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.post(endpoint, headers=headers, json=account)
            status_msg = f"Synchronisé (HTTP {resp.status_code})" if resp.status_code < 300 else f"HTTP {resp.status_code}"
            with self._lock:
                self._data["supabase"]["last_sync_at"] = time.time()
                self._data["supabase"]["last_sync_status"] = status_msg
                self._save_locked()
            return resp.status_code < 300
        except Exception as exc:
            with self._lock:
                self._data["supabase"]["last_sync_status"] = f"Erreur: {exc}"
                self._save_locked()
            return False

    def _add_proxy_locked(self, norm: Dict[str, Any]) -> Dict[str, Any]:
        for existing in self._data["proxy_pool"]:
            if existing["url"] == norm["url"]:
                return dict(existing)
        pid = self._next_id_locked("proxy")
        entry = {
            "id": pid,
            "url": norm["url"],
            "label": norm["label"],
            "protocol": norm["protocol"],
            "host": norm["host"],
            "port": norm["port"],
            "status": "Non testé",
            "last_public_ip": "",
            "latency_ms": None,
            "danael_reachable": None,
            "error": "",
            "restricted": False,
            "accounts_created": 0,
            "last_tested_at": None,
            "last_used_at": None,
            "created_at": time.time(),
        }
        self._data["proxy_pool"].append(entry)
        return dict(entry)

    def list_proxies(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(p) for p in self._data.get("proxy_pool", [])]

    def set_proxies(self, entries: List[Dict[str, Any]], replace: bool = True) -> List[Dict[str, Any]]:
        with self._lock:
            if replace:
                self._data["proxy_pool"] = []
                self._data["proxy_cursor"] = 0
            for norm in entries:
                self._add_proxy_locked(norm)
            self._save_locked()
            return [dict(p) for p in self._data["proxy_pool"]]

    def update_proxy(self, proxy_id: int, **fields: Any) -> Optional[Dict[str, Any]]:
        allowed = {
            "status", "last_public_ip", "latency_ms", "danael_reachable",
            "error", "restricted", "accounts_created", "last_tested_at", "last_used_at",
        }
        with self._lock:
            for p in self._data["proxy_pool"]:
                if p["id"] == proxy_id:
                    for k, v in fields.items():
                        if k in allowed:
                            p[k] = v
                    self._save_locked()
                    return dict(p)
            return None

    def mark_proxy_result(
        self,
        proxy_url: str,
        public_ip: str = "",
        success: bool = False,
        restricted: bool = False,
        error: str = "",
    ) -> None:
        if not proxy_url:
            return
        with self._lock:
            for p in self._data["proxy_pool"]:
                if p["url"] == proxy_url or (public_ip and p.get("last_public_ip") == public_ip):
                    p["last_used_at"] = time.time()
                    if public_ip:
                        p["last_public_ip"] = public_ip
                    if success:
                        p["accounts_created"] = int(p.get("accounts_created", 0)) + 1
                        p["restricted"] = True
                        p["status"] = "Utilisé (4j)"
                        p["error"] = ""
                    if restricted and not success:
                        p["restricted"] = True
                        p["status"] = "Limite IP (4j)"
                    elif error:
                        p["status"] = "Inaccessible"
                        p["error"] = error
                    self._save_locked()
                    return

    def delete_proxy(self, proxy_id: int) -> bool:
        with self._lock:
            before = len(self._data["proxy_pool"])
            self._data["proxy_pool"] = [p for p in self._data["proxy_pool"] if p["id"] != proxy_id]
            changed = len(self._data["proxy_pool"]) < before
            if changed:
                self._save_locked()
            return changed

    def clear_proxies(self) -> None:
        with self._lock:
            self._data["proxy_pool"] = []
            self._data["proxy_cursor"] = 0
            self._save_locked()

    def pop_next_proxy(self, only_fresh: bool = False) -> Optional[Dict[str, Any]]:
        with self._lock:
            pool = self._data.get("proxy_pool", [])
            if not pool:
                return None
            candidates = [
                (idx, p) for idx, p in enumerate(pool)
                if not p.get("restricted") and p.get("status") not in ("Inaccessible", "Utilisé (4j)", "Limite IP (4j)")
            ]
            if not candidates:
                if only_fresh:
                    return None
                candidates = [(idx, p) for idx, p in enumerate(pool) if p.get("status") != "Inaccessible"]
            if not candidates:
                candidates = list(enumerate(pool))

            cursor = int(self._data.get("proxy_cursor", 0)) % len(pool)
            chosen_idx, chosen = candidates[0]
            for idx, p in candidates:
                if idx >= cursor:
                    chosen_idx, chosen = idx, p
                    break
            self._data["proxy_cursor"] = (chosen_idx + 1) % len(pool)
            chosen["last_used_at"] = time.time()
            self._save_locked()
            return dict(chosen)

    def get_used_ips_recent(self, days: int = 4) -> set:
        cutoff = time.time() - (days * 86400)
        with self._lock:
            used = set()
            for acc in self._data.get("accounts", []):
                ip = (acc.get("public_ip_used") or "").strip()
                if ip and (acc.get("created_at") or 0) >= cutoff:
                    used.add(ip)
            for p in self._data.get("proxy_pool", []):
                ip = (p.get("last_public_ip") or "").strip()
                if ip and (p.get("restricted") or p.get("status") in ("Utilisé (4j)", "Limite IP (4j)")):
                    used.add(ip)
            return used

    def is_ip_recently_used(self, ip: str, days: int = 4) -> bool:
        val = (ip or "").strip()
        if not val:
            return False
        return val in self.get_used_ips_recent(days=days)

    def get_auto_pool_config(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._data.get("auto_pool", DEFAULT_STORE["auto_pool"]))

    def update_auto_pool_config(self, **fields: Any) -> Dict[str, Any]:
        allowed = {
            "enabled", "interval_seconds", "target_alive",
            "max_candidates", "last_run_at", "last_found_count",
        }
        with self._lock:
            cfg = self._data.setdefault("auto_pool", dict(DEFAULT_STORE["auto_pool"]))
            for k, v in fields.items():
                if k in allowed:
                    cfg[k] = v
            self._save_locked()
            return dict(cfg)

    def merge_discovered_proxies(self, discovered: List[Dict[str, Any]], replace_dead: bool = True) -> List[Dict[str, Any]]:
        with self._lock:
            if replace_dead:
                self._data["proxy_pool"] = [
                    p for p in self._data.get("proxy_pool", [])
                    if p.get("status") not in ("Inaccessible", "Partiel (danael.fun bloqué)")
                ]
            by_url = {p["url"]: p for p in self._data["proxy_pool"]}
            for item in discovered:
                existing = by_url.get(item["url"])
                if existing:
                    existing["last_public_ip"] = item.get("last_public_ip", "")
                    existing["latency_ms"] = item.get("latency_ms")
                    existing["danael_reachable"] = True
                    if not existing.get("restricted"):
                        existing["status"] = "Disponible"
                    existing["error"] = ""
                    existing["last_tested_at"] = time.time()
                else:
                    added = self._add_proxy_locked(item)
                    for p in self._data["proxy_pool"]:
                        if p["id"] == added["id"]:
                            p["last_public_ip"] = item.get("last_public_ip", "")
                            p["latency_ms"] = item.get("latency_ms")
                            p["danael_reachable"] = True
                            p["status"] = "Disponible"
                            p["last_tested_at"] = time.time()
                            break
            self._save_locked()
            return [dict(p) for p in self._data["proxy_pool"]]


storage = JsonStorageManager()

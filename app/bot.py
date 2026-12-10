import asyncio
import html
import json
import logging
import re
import secrets
import string
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

import httpx

from app.config import LOGS_DIR, TARGET_CREATE_URL, TARGET_URL
from app.ip_study import (
    KNOWN_SERVERS,
    _normalize_proxy_url,
    benchmark_servers,
    probe_http_egress,
)
from app.storage import storage

logger = logging.getLogger("danael.bot")
if not logger.handlers:
    logger.setLevel(logging.INFO)
    fh = logging.FileHandler(LOGS_DIR / "automation.log", encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(fh)

LogCallback = Callable[[str, str, Optional[int]], Awaitable[None]]

USER_AGENTS = [
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
]
DEFAULT_UA = USER_AGENTS[0]


def rotate_user_agent() -> str:
    return secrets.choice(USER_AGENTS)


def generate_valid_username() -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "usr" + "".join(secrets.choice(alphabet) for _ in range(7))


def generate_strong_password(length: int = 12) -> str:
    lower = string.ascii_lowercase
    upper = string.ascii_uppercase
    digits = string.digits
    pool = lower + upper + digits
    chars = [
        secrets.choice(lower),
        secrets.choice(upper),
        secrets.choice(digits),
    ] + [secrets.choice(pool) for _ in range(length - 3)]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _strip_tags(raw_html: str) -> str:
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw_html, flags=re.DOTALL | re.IGNORECASE)
    text = re.sub(r"<br\s*/?>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"</(p|div|li|tr|h\d|section|article)>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    lines = [" ".join(line.split()) for line in text.splitlines()]
    return "\n".join(line for line in lines if line)


def parse_danael_form_html(html_text: str, current_url: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    title_m = re.search(r"<title>(.*?)</title>", html_text, re.IGNORECASE | re.DOTALL)
    title = html.unescape(title_m.group(1)).strip() if title_m else ""

    has_form = bool(re.search(r'<form[^>]+id=["\']account-form["\']', html_text, re.IGNORECASE))
    has_captcha = bool(
        re.search(r"(cf-turnstile|g-recaptcha|h-captcha|recaptcha/api\.js|challenges\.cloudflare\.com)", html_text, re.IGNORECASE)
    )

    ui_data: Dict[str, Any] = {}
    ui_m = re.search(r'<script[^>]+id=["\']ui-data["\'][^>]*>(.*?)</script>', html_text, re.DOTALL | re.IGNORECASE)
    if ui_m:
        try:
            ui_data = json.loads(ui_m.group(1).strip())
        except Exception:
            ui_data = {}

    cards: List[Dict[str, Any]] = []
    label_blocks = re.findall(
        r'<label[^>]+class=["\'][^"\']*server-option[^"\']*["\'][^>]*>(.*?)</label>',
        html_text,
        re.DOTALL | re.IGNORECASE,
    )
    known_map = {s["key"]: s for s in KNOWN_SERVERS}

    for block in label_blocks:
        val_m = re.search(r'name=["\']server_choice["\'][^>]*value=["\']([^"\']+)["\']', block, re.IGNORECASE)
        if not val_m:
            continue
        key = val_m.group(1).strip()
        srv_meta = (ui_data.get("servers") or {}).get(key, {})
        fallback = known_map.get(key, {})
        count_m = re.search(r"(\d+)\s*/\s*(\d+)", block)
        weekly_used = int(count_m.group(1)) if count_m else None
        weekly_limit = int(count_m.group(2)) if count_m else None
        cards.append(
            {
                "key": key,
                "name": srv_meta.get("name") or fallback.get("name") or key,
                "city": srv_meta.get("state") or fallback.get("city") or "",
                "domain": srv_meta.get("domain") or fallback.get("domain") or "",
                "port": 443,
                "weekly_used": weekly_used,
                "weekly_limit": weekly_limit,
            }
        )

    if not cards:
        cards = [dict(s) for s in KNOWN_SERVERS]

    return cards, {
        "url": current_url,
        "title": title,
        "hasForm": has_form,
        "hasCaptcha": has_captcha,
    }


def parse_created_credentials(
    body_text: str,
    html_text: str,
    submitted_username: str,
    submitted_password: str,
    server: Dict[str, Any],
) -> Dict[str, Any]:
    combined = html.unescape(body_text + "\n" + html_text)
    vmess_matches = list(dict.fromkeys(re.findall(r"vmess://[A-Za-z0-9+/=_-]+", combined)))
    vless_matches = list(dict.fromkeys(re.findall(r"vless://[^\s\"'<>]+", combined)))

    vmess_ws_uri = vmess_matches[0] if len(vmess_matches) >= 1 else ""
    vmess_wss_uri = vmess_matches[1] if len(vmess_matches) >= 2 else vmess_ws_uri
    vless_ws_uri = vless_matches[0] if len(vless_matches) >= 1 else ""
    vless_wss_uri = vless_matches[1] if len(vless_matches) >= 2 else vless_ws_uri
    vmess_uri = vmess_wss_uri or vmess_ws_uri
    vless_uri = vless_wss_uri or vless_ws_uri

    full_username = f"danaelssh-{submitted_username}"
    user_match = re.search(r"Username:\s*(danaelssh-[A-Za-z0-9_-]+)", body_text) or re.search(
        r"(danaelssh-[A-Za-z0-9_-]+)", body_text
    )
    if user_match:
        full_username = user_match.group(1)

    pass_match = re.search(
        r"(?:Password|Contraseña|Senha|Mot de passe)\s*:\s*([A-Za-z0-9!@#$%^&*_+\-=]{4,64})",
        body_text,
        re.IGNORECASE,
    )
    password = pass_match.group(1) if pass_match else submitted_password

    uuid_match = re.search(
        r"(?:UUID(?:\s*·\s*V2RAY)?)\s*:?\s*([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
        body_text,
        re.IGNORECASE,
    )
    uuid_val = uuid_match.group(1) if uuid_match else ""

    exp_match = re.search(
        r"(?:Expira|Expir\w*|Vencimiento|Valid\w*)\s*:\s*([0-9]{4}-[0-9]{2}-[0-9]{2}(?:[ T][0-9]{2}:[0-9]{2})?|[0-9]{2}/[0-9]{2}/[0-9]{4}|\d+\s*(?:days|días|jours))",
        body_text,
        re.IGNORECASE,
    )
    expires_at = exp_match.group(1) if exp_match else "4 days"

    host = server.get("domain", "")
    host_match = re.search(r"Host:\s*([a-z0-9]+\.cloudfront\.net)", body_text, re.IGNORECASE) or re.search(
        r"([a-z0-9]+\.cloudfront\.net)", body_text, re.IGNORECASE
    )
    if host_match:
        host = host_match.group(1)

    port_match = re.search(
        r"(?:Ports|Port|Puerto)\s*:?\s*([0-9]+(?:\s*\([^)]+\))?\s*/\s*[0-9]+|[0-9]+)",
        body_text,
        re.IGNORECASE,
    )
    if port_match:
        nums = re.findall(r"\d+", port_match.group(1))
        port = " / ".join(nums) if nums else "80 / 443"
    else:
        port = "80 / 443"

    ssh_payload_match = re.search(
        r"Payload:\s*(GET\s+/\S*\s+HTTP/1\.1\[crlf\][^\n]+)",
        body_text,
        re.IGNORECASE,
    )
    ssh_payload = ssh_payload_match.group(1).strip() if ssh_payload_match else ""
    ssh_payload = re.sub(r"\s*Copy configuration\s*$", "", ssh_payload, flags=re.IGNORECASE).strip()

    protocols = []
    if "ssh" in body_text.lower() or ssh_payload:
        protocols.append("SSH WebSocket")
    if vmess_uri:
        protocols.append("VMESS")
    if vless_uri:
        protocols.append("VLESS")
    protocol = " / ".join(protocols) if protocols else "SSH WebSocket / VMESS / VLESS"

    has_result_section = bool(
        re.search(r"(account created|your account is ready|cuenta creada|conta criada|your credentials)", body_text, re.IGNORECASE)
        and (vmess_uri or vless_uri or user_match)
    )

    return {
        "username": submitted_username,
        "full_username": full_username,
        "password": password,
        "uuid": uuid_val,
        "server_address": host,
        "port": port,
        "protocol": protocol,
        "expires_at": expires_at,
        "vmess_uri": vmess_uri,
        "vmess_ws_uri": vmess_ws_uri,
        "vmess_wss_uri": vmess_wss_uri,
        "vless_uri": vless_uri,
        "vless_ws_uri": vless_ws_uri,
        "vless_wss_uri": vless_wss_uri,
        "ssh_payload": ssh_payload,
        "has_real_credentials": has_result_section,
    }


def detect_provider_restriction(body_text: str, html_text: str) -> Optional[str]:
    lower = body_text.lower()
    patterns = [
        (r"already created an account|last 4 days from this ip|one active account per ip|only one account|una cuenta activa por ip|already have an active account|ya tienes una cuenta activa|limite.*ip|rate limit|too many requests|ya creaste",
         "Restriction danael.fun : 1 seul compte actif autorisé par adresse IP tous les 4 jours (compte déjà créé depuis cette IP)."),
        (r"weekly limit|límite semanal|server full|servidor lleno|capacidad máxima",
         "Restriction danael.fun : quota hebdomadaire du serveur atteint."),
        (r"username already|usuario ya existe|already exists|ya está en uso",
         "Nom d'utilisateur déjà existant sur ce serveur."),
        (r"checking your browser|just a moment|cf-chl|attention required|verify you are human",
         "Vérification anti-bot / Cloudflare détectée. Arrêt sans contournement."),
    ]
    for pattern, explanation in patterns:
        if re.search(pattern, lower):
            return explanation

    msg_match = re.search(
        r'class=["\'][^"\']*(?:submit-message|alert|error|notice|status-message)[^"\']*["\'][^>]*>(.*?)</',
        html_text,
        re.DOTALL | re.IGNORECASE,
    )
    if msg_match:
        txt = _strip_tags(msg_match.group(1)).strip()
        if txt:
            return txt
    return None


class DanaelAutomationRunner:
    def __init__(self) -> None:
        self._task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()
        self._log_callbacks: List[LogCallback] = []
        self.running = False
        self.current_operation_id: Optional[int] = None
        self.current_step: str = "Inactif"
        self.last_benchmark: List[Dict[str, Any]] = []
        self.last_benchmark_at: float = 0.0
        self.last_created_account: Optional[Dict[str, Any]] = None
        self.last_duration_sec: Optional[float] = None

    def register_log_callback(self, cb: LogCallback) -> None:
        self._log_callbacks.append(cb)

    async def emit_log(self, level: str, message: str, operation_id: Optional[int] = None) -> None:
        log_fn = getattr(logger, level.lower(), logger.info)
        log_fn(message)
        storage.add_log(level.upper(), message, operation_id=operation_id)
        for cb in list(self._log_callbacks):
            try:
                await cb(level.upper(), message, operation_id)
            except Exception:
                pass

    def _check_cancelled(self) -> None:
        if self._stop_event.is_set():
            raise asyncio.CancelledError("Arrêt demandé par l'utilisateur")

    def _build_client(self, session: Dict[str, Any], no_read_timeout: bool = True) -> httpx.AsyncClient:
        proxy = _normalize_proxy_url(session.get("proxy_url", "")) or None
        local_addr = (session.get("local_address") or "").strip()
        cookies = storage.load_session_cookies(session["id"])
        ua = session.get("user_agent") or DEFAULT_UA
        headers = {
            "User-Agent": ua,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9,fr;q=0.8",
        }
        timeout_cfg = httpx.Timeout(None, connect=10.0) if no_read_timeout else httpx.Timeout(45.0, connect=12.0)
        transport = httpx.AsyncHTTPTransport(proxy=proxy, local_address=local_addr) if local_addr else None
        return httpx.AsyncClient(
            proxy=proxy if not local_addr else None,
            transport=transport,
            cookies=cookies,
            headers=headers,
            timeout=timeout_cfg,
            follow_redirects=True,
        )

    async def inspect_and_benchmark(self, session_id: Optional[int] = None) -> Dict[str, Any]:
        session = storage.get_session(session_id) if session_id else storage.list_sessions()[0]
        if not session:
            raise ValueError("Aucune session disponible.")
        proxy_url = session.get("proxy_url", "")

        await self.emit_log("INFO", f"[{session['name']}] Inspection HTTP directe de {TARGET_URL} (mode Termux)...")
        ip_res = await probe_http_egress(
            proxy_url=proxy_url,
            local_address=session.get("local_address", ""),
            samples=1,
        )
        if ip_res.get("ip"):
            storage.update_session(
                session["id"],
                last_public_ip=ip_res["ip"],
                last_latency_ms=ip_res.get("latency_ms"),
                ip_verified_at=time.time(),
                connection_state="Connecté" if ip_res["ok"] else "Erreur",
            )

        async with self._build_client(session) as client:
            resp = await client.get(TARGET_CREATE_URL)
            resp.raise_for_status()
            storage.save_session_cookies(session["id"], client.cookies)
            discovered_servers, page_meta = parse_danael_form_html(resp.text, str(resp.url))

        benchmarked = await benchmark_servers(discovered_servers, proxy_url=proxy_url)
        self.last_benchmark = benchmarked
        self.last_benchmark_at = time.time()
        best = next((s for s in benchmarked if s.get("available")), None)
        if best:
            await self.emit_log(
                "INFO",
                f"Meilleur serveur : {best['name']} ({best['city']}) · {best['latency_ms']} ms · {best['mbps']} Mbps",
            )
        return {
            "target_url": page_meta.get("url", TARGET_CREATE_URL),
            "title": page_meta.get("title", ""),
            "has_form": page_meta.get("hasForm", False),
            "has_captcha": page_meta.get("hasCaptcha", False),
            "public_ip": ip_res.get("ip", ""),
            "servers": benchmarked,
            "best_server": best,
        }

    def start_creation(
        self,
        session_id: int,
        custom_username: str = "",
        custom_password: str = "",
        preferred_server: str = "auto",
    ) -> int:
        if self.running:
            raise RuntimeError("Une automatisation est déjà en cours.")
        session = storage.get_session(session_id)
        if not session:
            raise ValueError(f"Session #{session_id} introuvable.")

        self._stop_event.clear()
        self.running = True
        op_id = storage.create_operation(session["id"], session["name"], step="Démarrage")
        storage.update_operation(op_id, method_type=session.get("method_type", "direct_ipv4"))
        self.current_operation_id = op_id
        self.current_step = "Démarrage"

        self._task = asyncio.create_task(
            self._run_single_task(
                op_id=op_id,
                session=session,
                custom_username=custom_username.strip(),
                custom_password=custom_password.strip(),
                preferred_server=preferred_server.strip() or "auto",
            )
        )
        return op_id

    def start_auto_until_success(
        self,
        custom_username: str = "",
        custom_password: str = "",
        preferred_server: str = "auto",
    ) -> int:
        if self.running:
            raise RuntimeError("Une automatisation est déjà en cours.")

        self._stop_event.clear()
        self.running = True
        self.current_step = "Préparation des IPs & proxys..."
        op_id = storage.create_operation(None, "Auto-création (IP & Proxys)", step="Démarrage rapide")
        storage.update_operation(op_id, method_type="auto_ip_proxy_pool")
        self.current_operation_id = op_id
        self._task = asyncio.create_task(
            self._run_auto_until_success_task(
                first_op_id=op_id,
                custom_username=custom_username.strip(),
                custom_password=custom_password.strip(),
                preferred_server=preferred_server.strip() or "auto",
            )
        )
        return op_id

    def start_batch(
        self,
        preferred_server: str = "auto",
        delay_seconds: float = 2.0,
    ) -> int:
        if self.running:
            raise RuntimeError("Une automatisation est déjà en cours.")
        proxies = storage.list_proxies()
        eligible = [p for p in proxies if not p.get("restricted") and p.get("status") != "Inaccessible"]
        if not eligible:
            raise ValueError(
                "Aucun proxy disponible dans le pool (ajoutez et testez vos proxies dans data/proxies.json)."
            )

        self._stop_event.clear()
        self.running = True
        self.current_step = f"Rotation par lot (0/{len(eligible)})"
        first_op_id = storage.create_operation(None, f"Lot Pool ({len(eligible)} proxies)", step="Préparation lot")
        self.current_operation_id = first_op_id
        self._task = asyncio.create_task(
            self._run_batch_task(
                first_op_id=first_op_id,
                proxies=eligible,
                preferred_server=preferred_server.strip() or "auto",
                delay_seconds=max(0.5, float(delay_seconds)),
            )
        )
        return first_op_id

    async def stop_creation(self) -> bool:
        if not self.running or not self._task:
            return False
        self._stop_event.set()
        self._task.cancel()
        await self.emit_log("WARNING", "Arrêt demandé par l'utilisateur.", self.current_operation_id)
        return True

    async def _set_step(self, op_id: int, step: str, **extra: Any) -> None:
        self.current_step = step
        storage.update_operation(op_id, step=step, **extra)

    async def _run_single_task(
        self,
        op_id: int,
        session: Dict[str, Any],
        custom_username: str,
        custom_password: str,
        preferred_server: str,
    ) -> None:
        t0 = time.perf_counter()
        try:
            acc = await self._execute_session_workflow(
                op_id=op_id,
                session=session,
                custom_username=custom_username,
                custom_password=custom_password,
                preferred_server=preferred_server,
                fast_mode=True,
            )
            if acc:
                self.last_created_account = acc
                self.last_duration_sec = round(time.perf_counter() - t0, 2)
        finally:
            self.running = False
            self.current_operation_id = None
            self.current_step = "Inactif"

    def _schedule_pool_topup_if_needed(self) -> None:
        try:
            from app.proxy_harvester import auto_harvester
            fresh = [
                p for p in storage.list_proxies()
                if not p.get("restricted")
                and p.get("status") == "Disponible"
                and not storage.is_ip_recently_used(p.get("last_public_ip", ""))
            ]
            if len(fresh) < 3 and not auto_harvester.discovering:
                auto_harvester.start_discovery(target_alive=5, max_candidates=360, replace_dead=True)
        except Exception:
            pass

    async def _run_auto_until_success_task(
        self,
        first_op_id: int,
        custom_username: str,
        custom_password: str,
        preferred_server: str,
    ) -> None:
        from app.proxy_harvester import auto_harvester

        t_start = time.perf_counter()
        tried_urls: set = set()
        tried_ips: set = set(storage.get_used_ips_recent())
        attempt = 0

        try:
            storage.update_operation(first_op_id, status="running", step="Sélection IP & proxys")
            await self.emit_log(
                "INFO",
                "Démarrage création automatique : test des IPs et proxys disponibles jusqu'à obtention du compte...",
                first_op_id,
            )

            # Build prioritized queue:
            # 1) Pre-warmed Disponible pool proxies (fastest latency first)
            # 2) Configured user method proxies
            # 3) Untested pool proxies
            # 4) Direct IPv4 (if not recently used)
            # 5) Live streaming discovery passes until success
            async def try_exit(label: str, method_type: str, proxy_url: str, rotation_url: str = "") -> Optional[Dict[str, Any]]:
                nonlocal attempt
                self._check_cancelled()
                attempt += 1
                session = storage.create_session(
                    name=f"Auto #{attempt} ({label})",
                    method_type=method_type,
                    proxy_url=proxy_url,
                    rotation_url=rotation_url,
                    user_agent=rotate_user_agent(),
                    notes=f"Auto-création jusqu'au succès ({label})",
                )
                op_id = first_op_id if attempt == 1 else storage.create_operation(
                    session["id"], session["name"], step=f"Tentative #{attempt} ({label})"
                )
                if attempt == 1:
                    storage.update_operation(
                        op_id,
                        session_id=session["id"],
                        session_name=session["name"],
                        method_type=method_type,
                    )
                self.current_operation_id = op_id
                return await self._execute_session_workflow(
                    op_id=op_id,
                    session=session,
                    custom_username=custom_username,
                    custom_password=custom_password,
                    preferred_server=preferred_server,
                    fast_mode=True,
                )

            def collect_candidates() -> List[Dict[str, str]]:
                queue: List[Dict[str, str]] = []
                pool = storage.list_proxies()
                # Fast verified proxies first
                fresh_ok = sorted(
                    [
                        p for p in pool
                        if p["url"] not in tried_urls
                        and not p.get("restricted")
                        and p.get("status") == "Disponible"
                        and (not p.get("last_public_ip") or p["last_public_ip"] not in tried_ips)
                    ],
                    key=lambda x: x.get("latency_ms") or 9999.0,
                )
                for p in fresh_ok:
                    proto = p.get("protocol", "http")
                    queue.append({
                        "label": p["label"],
                        "method": f"{proto}_proxy" if proto in ("http", "https", "socks5") else "multi_egress_routing",
                        "proxy_url": p["url"],
                        "rotation_url": "",
                        "known_ip": p.get("last_public_ip", ""),
                    })

                # User-configured proxies from method_configs
                cfg = storage.get_method_configs()
                for key, mtype in [
                    ("socks5_proxy", "socks5_proxy"),
                    ("http_proxy", "http_proxy"),
                    ("https_proxy", "https_proxy"),
                    ("residential_proxy", "residential_proxy"),
                    ("mobile_4g_5g_proxy", "mobile_4g_5g_proxy"),
                    ("rotation_proxy", "provider_ip_rotation"),
                ]:
                    px = (cfg.get(key) or "").strip()
                    if px and px not in tried_urls:
                        queue.append({
                            "label": mtype,
                            "method": mtype,
                            "proxy_url": px,
                            "rotation_url": cfg.get("rotation_trigger_url", "") if key == "rotation_proxy" else "",
                            "known_ip": "",
                        })

                # Untested proxies already in pool
                untested = [
                    p for p in pool
                    if p["url"] not in tried_urls
                    and not p.get("restricted")
                    and p.get("status") not in ("Disponible", "Inaccessible", "Utilisé (4j)", "Limite IP (4j)")
                ]
                for p in untested:
                    proto = p.get("protocol", "http")
                    queue.append({
                        "label": p["label"],
                        "method": f"{proto}_proxy" if proto in ("http", "https", "socks5") else "multi_egress_routing",
                        "proxy_url": p["url"],
                        "rotation_url": "",
                        "known_ip": p.get("last_public_ip", ""),
                    })
                return queue

            # Phase 1: Try already known/warm proxies immediately
            for cand in collect_candidates():
                self._check_cancelled()
                if cand["proxy_url"] in tried_urls:
                    continue
                if cand["known_ip"] and cand["known_ip"] in tried_ips:
                    continue
                tried_urls.add(cand["proxy_url"])
                acc = await try_exit(cand["label"], cand["method"], cand["proxy_url"], cand["rotation_url"])
                if acc:
                    self.last_created_account = acc
                    self.last_duration_sec = round(time.perf_counter() - t_start, 2)
                    await self.emit_log(
                        "INFO",
                        f"Compte généré avec succès en {self.last_duration_sec}s : {acc['full_username']}",
                        self.current_operation_id,
                    )
                    self._schedule_pool_topup_if_needed()
                    return
                tried_ips = set(storage.get_used_ips_recent())

            # Phase 2: Try direct IPv4 if its public IP is not recently used
            if "direct_ipv4" not in tried_urls:
                tried_urls.add("direct_ipv4")
                direct_probe = await probe_http_egress(samples=1)
                direct_ip = direct_probe.get("ip", "")
                if direct_probe.get("ok") and direct_ip and direct_ip not in tried_ips:
                    acc = await try_exit("Direct IPv4", "direct_ipv4", "")
                    if acc:
                        self.last_created_account = acc
                        self.last_duration_sec = round(time.perf_counter() - t_start, 2)
                        await self.emit_log(
                            "INFO",
                            f"Compte généré avec succès en {self.last_duration_sec}s : {acc['full_username']}",
                            self.current_operation_id,
                        )
                        self._schedule_pool_topup_if_needed()
                        return

            # Phase 3: Auto-discover fresh public proxies and try them until one succeeds
            for wave_pass in range(1, 4):
                self._check_cancelled()
                self.current_step = f"Découverte automatique de proxys vierges (passe {wave_pass}/3)..."
                await self.emit_log(
                    "INFO",
                    f"Recherche rapide de nouveaux proxys vierges (passe {wave_pass}/3)...",
                    self.current_operation_id,
                )
                await auto_harvester.discover_now(target_alive=5, max_candidates=480, replace_dead=True)

                new_cands = collect_candidates()
                if not new_cands:
                    continue
                for cand in new_cands:
                    self._check_cancelled()
                    if cand["proxy_url"] in tried_urls:
                        continue
                    tried_urls.add(cand["proxy_url"])
                    acc = await try_exit(cand["label"], cand["method"], cand["proxy_url"], cand["rotation_url"])
                    if acc:
                        self.last_created_account = acc
                        self.last_duration_sec = round(time.perf_counter() - t_start, 2)
                        await self.emit_log(
                            "INFO",
                            f"Compte généré avec succès en {self.last_duration_sec}s : {acc['full_username']}",
                            self.current_operation_id,
                        )
                        self._schedule_pool_topup_if_needed()
                        return

            storage.update_operation(
                first_op_id,
                status="error",
                step="Aucun proxy disponible",
                error_message="Toutes les IPs/proxys testés ont échoué ou atteint la limite 4 jours. Réessayez ou ajoutez un proxy privé.",
                finished_at=time.time(),
            )
            await self.emit_log(
                "ERROR",
                "Toutes les sorties IP/proxys disponibles ont été testées sans succès.",
                first_op_id,
            )
        except asyncio.CancelledError:
            await self.emit_log("WARNING", "Création automatique interrompue par l'utilisateur.")
        finally:
            self.running = False
            self.current_operation_id = None
            self.current_step = "Inactif"

    async def _run_batch_task(
        self,
        first_op_id: int,
        proxies: List[Dict[str, Any]],
        preferred_server: str,
        delay_seconds: float,
    ) -> None:
        created_count = 0
        t_start = time.perf_counter()
        try:
            storage.update_operation(
                first_op_id,
                status="running",
                step=f"Lot démarré ({len(proxies)} proxies)",
                method_type="multi_egress_routing",
            )
            await self.emit_log("INFO", f"Démarrage rotation automatique sur {len(proxies)} proxy(s) du pool...", first_op_id)
            for idx, px in enumerate(proxies, start=1):
                self._check_cancelled()
                session = storage.create_session(
                    name=f"Pool #{px['id']} ({px['label']})",
                    method_type=f"{px['protocol']}_proxy" if px["protocol"] in ("http", "https", "socks5") else "multi_egress_routing",
                    proxy_url=px["url"],
                    user_agent=rotate_user_agent(),
                    notes=f"Session auto-isolée du pool ({px['label']})",
                )
                op_id = first_op_id if idx == 1 else storage.create_operation(
                    session["id"], session["name"], step=f"Proxy {idx}/{len(proxies)}"
                )
                if idx == 1:
                    storage.update_operation(
                        op_id,
                        session_id=session["id"],
                        session_name=session["name"],
                        method_type=session["method_type"],
                    )
                self.current_operation_id = op_id
                await self.emit_log("INFO", f"[Lot {idx}/{len(proxies)}] Session {session['name']} via {px['label']}...", op_id)
                acc = await self._execute_session_workflow(
                    op_id=op_id,
                    session=session,
                    custom_username="",
                    custom_password="",
                    preferred_server=preferred_server,
                    fast_mode=True,
                )
                if acc:
                    created_count += 1
                    self.last_created_account = acc
                    self.last_duration_sec = round(time.perf_counter() - t_start, 2)
                if idx < len(proxies):
                    self._check_cancelled()
                    await asyncio.sleep(delay_seconds)
            await self.emit_log("INFO", f"Lot terminé : {created_count}/{len(proxies)} compte(s) créé(s).")
        except asyncio.CancelledError:
            await self.emit_log("WARNING", "Rotation par lot interrompue par l'utilisateur.")
        finally:
            self.running = False
            self.current_operation_id = None
            self.current_step = "Inactif"

    async def _execute_session_workflow(
        self,
        op_id: int,
        session: Dict[str, Any],
        custom_username: str,
        custom_password: str,
        preferred_server: str,
        fast_mode: bool = True,
    ) -> Optional[Dict[str, Any]]:
        sid = session["id"]
        proxy_url = session.get("proxy_url", "")
        local_addr = session.get("local_address", "")
        rotation_url = session.get("rotation_url", "")

        try:
            if rotation_url:
                await self._set_step(op_id, "Rotation IP fournisseur")
                await self.emit_log("INFO", f"[{session['name']}] Déclenchement rotation IP autorisée...", op_id)
                try:
                    async with httpx.AsyncClient(timeout=10.0) as rc:
                        await rc.get(rotation_url)
                    await asyncio.sleep(1.0)
                except Exception as exc:
                    await self.emit_log("WARNING", f"Webhook de rotation injoignable : {exc}", op_id)

            async with self._build_client(session, no_read_timeout=True) as client:
                await self._set_step(op_id, f"Connexion & IP ({session['name']})")
                t_probe = time.perf_counter()

                # Run IP check and GET danael.fun concurrently in a single round-trip window
                ip_resp, get_resp = await asyncio.gather(
                    client.get("https://api.ipify.org?format=json"),
                    client.get(TARGET_CREATE_URL),
                )
                probe_ms = round((time.perf_counter() - t_probe) * 1000, 2)

                if ip_resp.status_code != 200:
                    raise RuntimeError(f"Échec vérification IP (HTTP {ip_resp.status_code})")
                public_ip = str(ip_resp.json().get("ip", "")).strip()
                if not public_ip:
                    raise RuntimeError("IP publique introuvable sur la sortie réseau.")

                get_resp.raise_for_status()
                storage.save_session_cookies(sid, client.cookies)
                storage.update_session(
                    sid,
                    last_public_ip=public_ip,
                    last_latency_ms=probe_ms,
                    ip_verified_at=time.time(),
                    connection_state="Connecté",
                )
                storage.update_operation(op_id, public_ip=public_ip)
                await self.emit_log("INFO", f"[{session['name']}] IP vérifiée : {public_ip} ({probe_ms} ms)", op_id)

                if proxy_url and storage.is_ip_recently_used(public_ip):
                    msg = f"IP {public_ip} déjà utilisée ces 4 derniers jours — passage au proxy suivant."
                    storage.mark_proxy_result(proxy_url, public_ip=public_ip, success=False, restricted=True)
                    storage.update_operation(
                        op_id,
                        status="restricted",
                        step="IP déjà utilisée (4j)",
                        provider_notice=msg,
                        finished_at=time.time(),
                    )
                    await self.emit_log("WARNING", msg, op_id)
                    return None

                self._check_cancelled()

                servers, page_meta = parse_danael_form_html(get_resp.text, str(get_resp.url))
                if page_meta.get("hasCaptcha"):
                    msg = "CAPTCHA / vérification anti-bot détectée. Arrêt par respect des règles du site."
                    storage.update_operation(
                        op_id, status="restricted", step="CAPTCHA détecté",
                        provider_notice=msg, finished_at=time.time(),
                    )
                    storage.append_session_history(sid, {"op_id": op_id, "status": "restricted", "detail": msg})
                    await self.emit_log("WARNING", msg, op_id)
                    return None

                if not page_meta.get("hasForm"):
                    body_now = _strip_tags(get_resp.text)
                    restriction = detect_provider_restriction(body_now, get_resp.text)
                    raise RuntimeError(restriction or "Formulaire #account-form introuvable sur danael.fun.")

                self._check_cancelled()

                await self._set_step(op_id, "Sélection rapide du meilleur serveur")
                use_cached_bench = (
                    fast_mode
                    and self.last_benchmark
                    and (time.time() - self.last_benchmark_at) < 180
                )
                if use_cached_bench:
                    # Merge current weekly quota from freshly parsed page cards
                    quota_by_key = {
                        s["key"]: (s.get("weekly_used"), s.get("weekly_limit"))
                        for s in servers
                    }
                    benchmarked = []
                    for s in self.last_benchmark:
                        wu, wl = quota_by_key.get(s["key"], (s.get("weekly_used"), s.get("weekly_limit")))
                        q_ok = True if (wu is None or not wl) else (wu < wl)
                        benchmarked.append({
                            **s,
                            "weekly_used": wu,
                            "weekly_limit": wl,
                            "quota_available": q_ok,
                            "available": bool(s.get("reachable") and q_ok),
                        })
                else:
                    benchmarked = await benchmark_servers(
                        servers,
                        proxy_url=proxy_url,
                        samples=1 if fast_mode else 3,
                        include_mbps=not fast_mode,
                    )
                    self.last_benchmark = benchmarked
                    self.last_benchmark_at = time.time()

                if preferred_server != "auto":
                    chosen = next((s for s in benchmarked if s["key"] == preferred_server and s["available"]), None)
                    if not chosen:
                        chosen = next((s for s in benchmarked if s["available"]), None)
                else:
                    chosen = next((s for s in benchmarked if s["available"]), None)

                if not chosen:
                    raise RuntimeError("Aucun serveur disponible (latence ou quota hebdomadaire plein).")

                storage.update_operation(
                    op_id,
                    server_selected=f"{chosen['name']} ({chosen['city']})",
                    server_domain=chosen["domain"],
                    latency_ms=chosen["latency_ms"],
                    mbps=chosen.get("mbps"),
                )
                await self.emit_log(
                    "INFO",
                    f"Serveur : {chosen['name']} ({chosen['city']}) — {chosen['latency_ms']} ms",
                    op_id,
                )
                self._check_cancelled()

                username = re.sub(r"[^a-zA-Z0-9]", "", custom_username)[:12]
                if len(username) < 3:
                    username = generate_valid_username()
                password = custom_password if len(custom_password) >= 5 else generate_strong_password()
                storage.update_operation(op_id, username=username)

                await self._set_step(op_id, f"Création du compte sur {chosen['name']}...")
                await self.emit_log("INFO", f"POST {get_resp.url} (user=danaelssh-{username})...", op_id)

                post_resp = await client.post(
                    str(get_resp.url),
                    data={
                        "server_choice": chosen["key"],
                        "username": username,
                        "password": password,
                    },
                    headers={"Referer": str(get_resp.url), "Origin": TARGET_URL},
                )
                storage.save_session_cookies(sid, client.cookies)

                body_text = _strip_tags(post_resp.text)
                parsed = parse_created_credentials(
                    body_text=body_text,
                    html_text=post_resp.text,
                    submitted_username=username,
                    submitted_password=password,
                    server=chosen,
                )

                restriction_msg = detect_provider_restriction(body_text, post_resp.text)
                if not parsed["has_real_credentials"]:
                    msg = restriction_msg or (
                        f"Réponse HTTP {post_resp.status_code} sans identifiants générés sur {post_resp.url}."
                    )
                    status_code = "restricted" if restriction_msg else "error"
                    storage.update_operation(
                        op_id,
                        status=status_code,
                        step="Restriction fournisseur" if restriction_msg else "Échec création",
                        provider_notice=msg,
                        error_message=msg,
                        finished_at=time.time(),
                    )
                    storage.append_session_history(
                        sid,
                        {"op_id": op_id, "status": status_code, "ip": public_ip, "detail": msg},
                    )
                    if proxy_url:
                        storage.mark_proxy_result(proxy_url, public_ip=public_ip, success=False, restricted=bool(restriction_msg), error="" if restriction_msg else msg)
                    await self.emit_log("WARNING" if restriction_msg else "ERROR", msg, op_id)
                    return None

                raw_summary = body_text[:4000]
                account = storage.save_account(
                    {
                        "operation_id": op_id,
                        "session_id": sid,
                        "session_name": session["name"],
                        "method_type": session.get("method_type", "direct_ipv4"),
                        "username": parsed["username"],
                        "full_username": parsed["full_username"],
                        "password": parsed["password"],
                        "uuid": parsed["uuid"],
                        "server_key": chosen["key"],
                        "server_name": chosen["name"],
                        "server_city": chosen["city"],
                        "server_address": parsed["server_address"],
                        "port": parsed["port"],
                        "protocol": parsed["protocol"],
                        "ssh_payload": parsed["ssh_payload"],
                        "vmess_uri": parsed["vmess_uri"],
                        "vmess_ws_uri": parsed["vmess_ws_uri"],
                        "vmess_wss_uri": parsed["vmess_wss_uri"],
                        "vless_uri": parsed["vless_uri"],
                        "vless_ws_uri": parsed["vless_ws_uri"],
                        "vless_wss_uri": parsed["vless_wss_uri"],
                        "raw_response": raw_summary,
                        "expires_at": parsed["expires_at"],
                        "public_ip_used": public_ip,
                    }
                )
                await storage.sync_account_to_supabase(account)
                if proxy_url:
                    storage.mark_proxy_result(proxy_url, public_ip=public_ip, success=True, restricted=False)

                storage.update_operation(
                    op_id,
                    status="success",
                    step="Terminé",
                    username=account["full_username"],
                    finished_at=time.time(),
                )
                storage.append_session_history(
                    sid,
                    {
                        "op_id": op_id,
                        "status": "success",
                        "ip": public_ip,
                        "account": account["full_username"],
                        "server": account["server_address"],
                    },
                )
                await self.emit_log(
                    "INFO",
                    f"Compte créé réellement : {account['full_username']} @ {account['server_address']} (IP {public_ip})",
                    op_id,
                )
                return account

        except asyncio.CancelledError:
            storage.update_operation(
                op_id,
                status="stopped",
                step="Arrêté",
                error_message="Opération arrêtée par l'utilisateur.",
                finished_at=time.time(),
            )
            await self.emit_log("WARNING", "Opération interrompue.", op_id)
            raise
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}".strip().rstrip(":")
            if proxy_url:
                storage.mark_proxy_result(proxy_url, error=err)
            storage.update_session(sid, connection_state="Erreur réseau")
            storage.update_operation(
                op_id,
                status="error",
                step="Échec",
                error_message=err,
                finished_at=time.time(),
            )
            storage.append_session_history(sid, {"op_id": op_id, "status": "error", "detail": err})
            await self.emit_log("ERROR", f"Erreur sur {session['name']} : {err}", op_id)
            return None


bot_runner = DanaelAutomationRunner()

import asyncio
import ipaddress
import random
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from app.config import TARGET_CREATE_URL
from app.ip_study import probe_http_egress
from app.storage import storage

LogFn = Callable[[str, str], Awaitable[None]]

PROXYSCRAPE_V4_URL = (
    "https://api.proxyscrape.com/v4/free-proxy-list/get"
    "?request=display_proxies&proxy_format=protocolipport&format=json&timeout=5000"
)

PUBLIC_PROXY_SOURCES: List[Dict[str, str]] = [
    {
        "name": "monosans-socks5",
        "protocol": "socks5",
        "url": "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
    },
    {
        "name": "monosans-http",
        "protocol": "http",
        "url": "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
    },
    {
        "name": "vakhov-socks5",
        "protocol": "socks5",
        "url": "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt",
    },
    {
        "name": "vakhov-https",
        "protocol": "http",
        "url": "https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/https.txt",
    },
    {
        "name": "proxifly-http",
        "protocol": "http",
        "url": "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/http/data.txt",
    },
    {
        "name": "proxifly-socks5",
        "protocol": "socks5",
        "url": "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt",
    },
]


def _parse_candidate_line(line: str, default_proto: str) -> Optional[str]:
    raw = (line or "").strip()
    if not raw or raw.startswith("#"):
        return None
    addr = raw.split("://")[-1].split()[0].strip()
    if ":" not in addr:
        return None
    host, _, port_str = addr.rpartition(":")
    host = host.strip("[]")
    if not host or not port_str.isdigit():
        return None
    port = int(port_str)
    if port < 1 or port > 65535:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    return f"{default_proto}://{host}:{port}"


async def fetch_public_candidates(max_candidates: int = 540) -> List[str]:
    priority_items: List[str] = []
    fallback_items: List[str] = []

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        async def fetch_proxyscrape_v4() -> List[str]:
            try:
                resp = await client.get(PROXYSCRAPE_V4_URL)
                if resp.status_code != 200:
                    return []
                rows = resp.json().get("proxies", [])
                alive_rows = [r for r in rows if r.get("alive") and r.get("proxy")]
                alive_rows.sort(key=lambda r: float(r.get("average_timeout") or 9999))
                out: List[str] = []
                for r in alive_rows[:220]:
                    px = str(r["proxy"]).strip()
                    proto = "socks5" if px.startswith("socks5://") else "http"
                    parsed = _parse_candidate_line(px, proto)
                    if parsed and (px.startswith(("http://", "https://", "socks5://"))):
                        out.append(parsed)
                return out
            except Exception:
                return []

        async def fetch_one(src: Dict[str, str]) -> tuple[str, List[str]]:
            try:
                resp = await client.get(src["url"])
                if resp.status_code != 200:
                    return src["name"], []
                items: List[str] = []
                for line in resp.text.splitlines():
                    parsed = _parse_candidate_line(line, src["protocol"])
                    if parsed:
                        items.append(parsed)
                if src["name"].startswith("proxifly"):
                    random.shuffle(items)
                return src["name"], items[:150]
            except Exception:
                return src["name"], []

        ps_v4, *fetched = await asyncio.gather(
            fetch_proxyscrape_v4(),
            *(fetch_one(s) for s in PUBLIC_PROXY_SOURCES),
        )

    priority_items.extend(ps_v4)
    for name, chunk in fetched:
        if name.startswith(("monosans", "vakhov")):
            priority_items.extend(chunk)
        else:
            fallback_items.extend(chunk)

    seen = set()
    subnet_counts: Dict[str, int] = {}
    diverse: List[str] = []
    for px in priority_items + fallback_items:
        if px in seen:
            continue
        seen.add(px)
        host = urlparse(px).hostname or ""
        prefix = ".".join(host.split(".")[:3]) if "." in host else host
        if subnet_counts.get(prefix, 0) >= 2:
            continue
        subnet_counts[prefix] = subnet_counts.get(prefix, 0) + 1
        diverse.append(px)
        if len(diverse) >= max_candidates:
            break
    return diverse


async def probe_candidate_for_danael(
    proxy_url: str,
    direct_ip: str = "",
    used_ips: Optional[set] = None,
    timeout_sec: float = 4.5,
) -> Optional[Dict[str, Any]]:
    async def _run() -> Optional[Dict[str, Any]]:
        t0 = time.perf_counter()
        async with httpx.AsyncClient(
            proxy=proxy_url,
            trust_env=False,
            timeout=httpx.Timeout(timeout_sec, connect=2.5),
            follow_redirects=True,
        ) as client:
            r_ip, r_target = await asyncio.gather(
                client.get("https://api.ipify.org"),
                client.get(TARGET_CREATE_URL),
                return_exceptions=True,
            )
            if isinstance(r_ip, Exception) or r_ip.status_code != 200:
                return None
            if isinstance(r_target, Exception) or r_target.status_code != 200:
                return None
            if 'id="account-form"' not in r_target.text:
                return None

            ip_str = r_ip.text.strip()
            try:
                ipaddress.ip_address(ip_str)
            except ValueError:
                return None

            if direct_ip and ip_str == direct_ip:
                return None
            if used_ips and ip_str in used_ips:
                return None

            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            parsed = urlparse(proxy_url)
            return {
                "url": proxy_url,
                "label": f"{parsed.hostname}:{parsed.port}",
                "protocol": parsed.scheme,
                "host": parsed.hostname,
                "port": parsed.port,
                "last_public_ip": ip_str,
                "latency_ms": latency_ms,
                "danael_reachable": True,
                "status": "Disponible",
            }

    try:
        return await asyncio.wait_for(_run(), timeout=timeout_sec + 1.5)
    except Exception:
        return None


class AutoProxyHarvester:
    def __init__(self) -> None:
        self._task: Optional[asyncio.Task] = None
        self._refresh_loop_task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()
        self.discovering = False
        self.status_text = "Inactif"
        self._log_fn: Optional[LogFn] = None

    def register_logger(self, fn: LogFn) -> None:
        self._log_fn = fn

    async def _log(self, level: str, msg: str) -> None:
        if self._log_fn:
            await self._log_fn(level, msg)

    def ensure_refresh_loop(self) -> None:
        if self._refresh_loop_task is None or self._refresh_loop_task.done():
            self._refresh_loop_task = asyncio.create_task(self._auto_refresh_loop())

    async def _auto_refresh_loop(self) -> None:
        while True:
            try:
                cfg = storage.get_auto_pool_config()
                if cfg.get("enabled") and not self.discovering:
                    last_run = cfg.get("last_run_at") or 0
                    interval = max(60, int(cfg.get("interval_seconds", 300)))
                    if time.time() - last_run >= interval:
                        self.start_discovery(
                            target_alive=int(cfg.get("target_alive", 5)),
                            max_candidates=int(cfg.get("max_candidates", 360)),
                            replace_dead=True,
                        )
            except Exception:
                pass
            await asyncio.sleep(15)

    def start_discovery(
        self,
        target_alive: int = 5,
        max_candidates: int = 540,
        replace_dead: bool = True,
    ) -> bool:
        if self.discovering:
            return False
        self._stop_event.clear()
        self.discovering = True
        self.status_text = "Téléchargement des listes publiques..."
        self._task = asyncio.create_task(
            self._run_discovery(
                target_alive=max(1, min(25, target_alive)),
                max_candidates=max(60, min(900, max_candidates)),
                replace_dead=replace_dead,
            )
        )
        return True

    async def discover_now(
        self,
        target_alive: int = 3,
        max_candidates: int = 420,
        replace_dead: bool = True,
    ) -> List[Dict[str, Any]]:
        if self.discovering and self._task:
            await self._task
            return storage.list_proxies()
        self._stop_event.clear()
        self.discovering = True
        self.status_text = "Auto-découverte rapide..."
        await self._run_discovery(
            target_alive=max(1, min(10, target_alive)),
            max_candidates=max(90, min(600, max_candidates)),
            replace_dead=replace_dead,
        )
        return storage.list_proxies()

    async def stop_discovery(self) -> bool:
        if not self.discovering or not self._task:
            return False
        self._stop_event.set()
        self._task.cancel()
        self.status_text = "Arrêt demandé"
        await self._log("WARNING", "Arrêt du scan de proxys demandé.")
        return True

    async def _run_discovery(
        self,
        target_alive: int,
        max_candidates: int,
        replace_dead: bool,
    ) -> None:
        found: List[Dict[str, Any]] = []
        seen_ips = set()
        used_ips = storage.get_used_ips_recent()
        try:
            await self._log(
                "INFO",
                f"[Auto-Pool] Recherche rapide (objectif : {target_alive} proxy(s) vierges sur danael.fun, max {max_candidates} candidats)...",
            )
            direct_probe = await probe_http_egress(samples=1)
            direct_ip = direct_probe.get("ip", "")

            candidates = await fetch_public_candidates(max_candidates=max_candidates)
            if not candidates:
                self.status_text = "Aucun candidat téléchargé"
                await self._log("WARNING", "[Auto-Pool] Impossible de récupérer des candidats depuis les sources publiques.")
                return

            await self._log("INFO", f"[Auto-Pool] {len(candidates)} candidats chargés — scan streaming haute concurrence...")
            sem = asyncio.Semaphore(140)

            async def limited_probe(px: str) -> Optional[Dict[str, Any]]:
                if self._stop_event.is_set():
                    return None
                async with sem:
                    if self._stop_event.is_set():
                        return None
                    return await probe_candidate_for_danael(px, direct_ip=direct_ip, used_ips=used_ips)

            tasks = [asyncio.create_task(limited_probe(px)) for px in candidates]
            try:
                for fut in asyncio.as_completed(tasks):
                    if self._stop_event.is_set():
                        break
                    item = await fut
                    if item and item["last_public_ip"] not in seen_ips:
                        seen_ips.add(item["last_public_ip"])
                        found.append(item)
                        self.status_text = f"Trouvé {len(found)}/{target_alive} ({item['last_public_ip']} · {item['latency_ms']} ms)"
                        storage.merge_discovered_proxies([item], replace_dead=False)
                        if len(found) >= target_alive:
                            break
            finally:
                for t in tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

            found.sort(key=lambda x: x["latency_ms"])
            storage.merge_discovered_proxies(found, replace_dead=replace_dead)
            storage.update_auto_pool_config(last_run_at=time.time(), last_found_count=len(found))

            if found:
                summary = ", ".join(f"{p['label']} ({p['last_public_ip']}, {p['latency_ms']} ms)" for p in found[:4])
                self.status_text = f"Prêt : {len(found)} proxy(s) vivant(s)"
                await self._log("INFO", f"[Auto-Pool] Enregistrés dans data/proxies.json : {summary}")
            else:
                self.status_text = "Terminé : 0 proxy public compatible trouvé"
                await self._log(
                    "WARNING",
                    "[Auto-Pool] 0 proxy public vierge n'a passé la vérification HTTPS + danael.fun sur cet échantillon.",
                )

        except asyncio.CancelledError:
            self.status_text = "Scan interrompu"
            if found:
                storage.merge_discovered_proxies(found, replace_dead=replace_dead)
        except Exception as exc:
            self.status_text = f"Erreur : {exc}"
            await self._log("ERROR", f"[Auto-Pool] Erreur : {exc}")
        finally:
            self.discovering = False


auto_harvester = AutoProxyHarvester()

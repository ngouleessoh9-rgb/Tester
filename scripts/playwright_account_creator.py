"""Version corrigée et fonctionnelle du script Playwright de création sur danael.fun.

Note Termux/Android : Chromium Playwright ne tourne pas nativement sous Termux ;
sur Termux, utilisez le moteur Python natif (httpx) via FastAPI (`app/bot.py`).
Ce script autonome corrige tous les bugs de l'exemple fourni et fonctionne sur Linux/PC.
"""

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.bot import (
    detect_provider_restriction,
    generate_strong_password,
    generate_valid_username,
    parse_created_credentials,
    parse_danael_form_html,
    rotate_user_agent,
)
from app.config import PROXIES_FILE, TARGET_CREATE_URL
from app.ip_study import benchmark_servers, probe_http_egress
from app.storage import normalize_proxy_entry, storage

cur_pw = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "")
if Path("/tmp/pw-browsers").exists() and (not cur_pw or cur_pw == "/ms-playwright"):
    os.environ["PLAYWRIGHT_BROWSERS_PATH"] = "/tmp/pw-browsers"

from playwright.async_api import async_playwright

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("playwright_account_creator")


def to_playwright_proxy(proxy_url: str) -> Optional[Dict[str, str]]:
    if not proxy_url:
        return None
    parsed = urlparse(proxy_url)
    if not parsed.hostname:
        return None
    server = f"{parsed.scheme}://{parsed.hostname}:{parsed.port or 80}"
    cfg: Dict[str, str] = {"server": server}
    if parsed.username:
        cfg["username"] = parsed.username
    if parsed.password:
        cfg["password"] = parsed.password
    return cfg


def load_next_proxy(explicit_proxy: str = "") -> Optional[Dict[str, Any]]:
    if explicit_proxy:
        return normalize_proxy_entry(explicit_proxy)
    if PROXIES_FILE.exists():
        try:
            items = json.loads(PROXIES_FILE.read_text(encoding="utf-8"))
            if isinstance(items, list):
                for item in items:
                    norm = normalize_proxy_entry(item)
                    if norm and item.get("status") not in ("Inaccessible", "Limite IP (4j)"):
                        return norm
        except Exception:
            pass
    return storage.pop_next_proxy()


async def save_account_via_backend(account_data: Dict[str, Any], backend_url: str) -> None:
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(f"{backend_url.rstrip('/')}/api/accounts", json=account_data)
            if resp.status_code == 200:
                logger.info("Compte enregistré via API backend : %s", account_data["full_username"])
                return
    except Exception:
        pass
    saved = storage.save_account(account_data)
    logger.info("Compte enregistré localement dans data/store.json (#%s) : %s", saved["id"], saved["full_username"])


async def create_account_with_playwright(
    proxy_url: str = "",
    preferred_server: str = "auto",
    headless: bool = True,
    backend_url: str = "http://127.0.0.1:8001",
) -> Dict[str, Any]:
    proxy_entry = load_next_proxy(proxy_url)
    effective_proxy = proxy_entry["url"] if proxy_entry else ""
    pw_proxy = to_playwright_proxy(effective_proxy)
    user_agent = rotate_user_agent()

    egress = await probe_http_egress(proxy_url=effective_proxy, samples=1)
    public_ip = egress.get("ip", "")
    logger.info("Sortie réseau : %s | IP publique : %s", effective_proxy or "Directe", public_ip or "inconnue")

    async with async_playwright() as p:
        launch_kwargs: Dict[str, Any] = {
            "headless": headless,
            "args": [
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--disable-blink-features=AutomationControlled",
            ],
        }
        if pw_proxy:
            launch_kwargs["proxy"] = pw_proxy

        browser = await p.chromium.launch(**launch_kwargs)
        context = await browser.new_context(
            ignore_https_errors=True,
            viewport={"width": 1280, "height": 800},
            user_agent=user_agent,
        )
        page = await context.new_page()
        await page.add_init_script("Object.defineProperty(navigator, 'webdriver', { get: () => undefined });")

        try:
            logger.info("Ouverture de %s ...", TARGET_CREATE_URL)
            await page.goto(TARGET_CREATE_URL, wait_until="domcontentloaded", timeout=30000)
            await page.wait_for_selector("#account-form", timeout=15000)

            html_text = await page.content()
            servers, page_meta = parse_danael_form_html(html_text, page.url)
            if page_meta.get("hasCaptcha"):
                return {"ok": False, "status": "restricted", "message": "CAPTCHA détecté sur la page."}

            benchmarked = await benchmark_servers(servers, proxy_url=effective_proxy)
            if preferred_server != "auto":
                chosen = next((s for s in benchmarked if s["key"] == preferred_server and s["available"]), None)
                if not chosen:
                    chosen = next((s for s in benchmarked if s["available"]), None)
            else:
                chosen = next((s for s in benchmarked if s["available"]), None)

            if not chosen:
                return {"ok": False, "status": "error", "message": "Aucun serveur disponible."}

            logger.info("Meilleur serveur sélectionné : %s (%s ms)", chosen["name"], chosen["latency_ms"])

            radio_selector = f'input[name="server_choice"][value="{chosen["key"]}"]'
            await page.locator(radio_selector).check(force=True)

            username = generate_valid_username()
            password = generate_strong_password()
            await page.fill("#username", username)
            await page.fill("#password", password)

            async with page.expect_navigation(wait_until="domcontentloaded", timeout=30000):
                await page.click("#create-account")

            result_html = await page.content()
            body_text = await page.inner_text("body")
            parsed = parse_created_credentials(
                body_text=body_text,
                html_text=result_html,
                submitted_username=username,
                submitted_password=password,
                server=chosen,
            )
            restriction = detect_provider_restriction(body_text, result_html)

            if not parsed["has_real_credentials"]:
                msg = restriction or f"Aucun identifiant généré sur {page.url}"
                if effective_proxy:
                    storage.mark_proxy_result(effective_proxy, public_ip=public_ip, success=False, restricted=bool(restriction))
                logger.warning("Création refusée/non aboutie : %s", msg)
                return {
                    "ok": False,
                    "status": "restricted" if restriction else "error",
                    "public_ip": public_ip,
                    "server": chosen["name"],
                    "latency_ms": chosen["latency_ms"],
                    "message": msg,
                }

            account_data = {
                "session_name": f"Playwright ({proxy_entry['label'] if proxy_entry else 'Direct'})",
                "method_type": "playwright",
                "username": parsed["username"],
                "full_username": parsed["full_username"],
                "password": parsed["password"],
                "server_key": chosen["key"],
                "server_name": chosen["name"],
                "server_city": chosen["city"],
                "server_address": parsed["server_address"],
                "port": parsed["port"],
                "protocol": parsed["protocol"],
                "ssh_payload": parsed["ssh_payload"],
                "vmess_uri": parsed["vmess_uri"],
                "vless_uri": parsed["vless_uri"],
                "raw_response": body_text[:4000],
                "expires_at": parsed["expires_at"],
                "public_ip_used": public_ip,
            }
            await save_account_via_backend(account_data, backend_url=backend_url)
            if effective_proxy:
                storage.mark_proxy_result(effective_proxy, public_ip=public_ip, success=True, restricted=False)
            logger.info("Compte créé avec succès : %s @ %s", parsed["full_username"], parsed["server_address"])
            return {"ok": True, "status": "success", "account": account_data}
        finally:
            await context.close()
            await browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Créateur Playwright corrigé pour danael.fun")
    parser.add_argument("--proxy", default="", help="Proxy optionnel (ex: http://user:pass@ip:port)")
    parser.add_argument("--server", default="auto", choices=["auto", "usa", "uk", "mexico"])
    parser.add_argument("--headed", action="store_true", help="Afficher la fenêtre Chromium")
    args = parser.parse_args()

    result = asyncio.run(
        create_account_with_playwright(
            proxy_url=args.proxy,
            preferred_server=args.server,
            headless=not args.headed,
        )
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))

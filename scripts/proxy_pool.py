"""Version corrigée et améliorée du pool auto-renouvelé de proxys (compatible Termux & PC).

Corrections par rapport au script original (proxy_pool.py) :
1. Utilise httpx[socks] + asyncio au lieu de requests + 100 threads OS (natif Termux).
2. Timeout global strict par coroutine (évite les blocages infinis sur SOCKS5/TLS morts).
3. Vérifie que la réponse d'ipify est une vraie adresse IP distincte (pas une page HTML captive)
   et teste l'accessibilité réelle de https://danael.fun/create/cloudfront/?lang=en (#account-form).
4. Scan par vagues avec arrêt anticipé dès qu'un objectif de proxys vivants est atteint, sans
   jamais rester bloqué dans une boucle infinie `while size() == 0`.
5. Sauvegarde les proxys vivants dans `data/proxies.json` pour utilisation directe par l'app web.
"""

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.ip_study import probe_http_egress
from app.proxy_harvester import fetch_public_candidates, probe_candidate_for_danael
from app.storage import storage


async def refresh_once(target_alive: int = 5, max_candidates: int = 360) -> list[dict]:
    direct = await probe_http_egress(samples=1)
    direct_ip = direct.get("ip", "")
    print(f"[pool] IP directe actuelle : {direct_ip or 'inconnue'}")

    candidates = await fetch_public_candidates(max_candidates=max_candidates)
    print(f"[pool] {len(candidates)} candidats téléchargés, scan par vagues (cible={target_alive})...")

    alive: list[dict] = []
    seen_ips: set[str] = set()
    sem = asyncio.Semaphore(80)
    wave_size = 90

    async def limited_probe(px: str):
        async with sem:
            return await probe_candidate_for_danael(px, direct_ip=direct_ip)

    for idx in range(0, len(candidates), wave_size):
        wave = candidates[idx : idx + wave_size]
        res = await asyncio.gather(*(limited_probe(px) for px in wave))
        for item in res:
            if item and item["last_public_ip"] not in seen_ips:
                seen_ips.add(item["last_public_ip"])
                alive.append(item)
                print(
                    f"  + {item['url']} -> IP {item['last_public_ip']} ({item['latency_ms']} ms)"
                )
        if len(alive) >= target_alive:
            break

    alive.sort(key=lambda x: x["latency_ms"])
    storage.merge_discovered_proxies(alive, replace_dead=True)
    print(f"[pool] Terminé : {len(alive)} proxy(s) opérationnel(s) sauvegardé(s) dans data/proxies.json")
    return alive


async def main() -> None:
    parser = argparse.ArgumentParser(description="Auto-découverte & validation de proxys pour danael.fun")
    parser.add_argument("--target", type=int, default=5, help="Nombre de proxys vivants visé par cycle")
    parser.add_argument("--max-candidates", type=int, default=360, help="Nombre max de candidats testés")
    parser.add_argument("--refresh", type=int, default=0, help="Intervalle de rafraîchissement en secondes (0 = une seule fois)")
    args = parser.parse_args()

    while True:
        await refresh_once(target_alive=args.target, max_candidates=args.max_candidates)
        if args.refresh <= 0:
            break
        print(f"[pool] Pause {args.refresh}s avant le prochain rafraîchissement...")
        await asyncio.sleep(args.refresh)


if __name__ == "__main__":
    asyncio.run(main())

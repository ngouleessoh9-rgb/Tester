import asyncio
import os
import re
import resource
import shutil
import socket
import ssl
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from app.config import TARGET_URL, detect_environment

DANAEL_MBPS_URL = "https://danael.fun/create/cloudfront/mbps.php"

KNOWN_SERVERS = [
    {
        "key": "usa",
        "name": "USA",
        "city": "Miami",
        "domain": "d76eob7wpy03j.cloudfront.net",
        "port": 443,
    },
    {
        "key": "uk",
        "name": "United Kingdom",
        "city": "London",
        "domain": "d37bawnvqx75hf.cloudfront.net",
        "port": 443,
    },
    {
        "key": "mexico",
        "name": "Mexico",
        "city": "Monterrey",
        "domain": "d1n25gxhpkdmmt.cloudfront.net",
        "port": 443,
    },
]


def _normalize_proxy_url(raw: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    if "://" not in val:
        return f"http://{val}"
    return val


def _rss_mb() -> float:
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # Linux reports KB
    return round(usage / 1024.0, 1)


def scan_network_interfaces() -> List[Dict[str, Any]]:
    interfaces: List[Dict[str, Any]] = []
    parsed_by_name: Dict[str, Dict[str, Any]] = {}

    if shutil.which("ip"):
        try:
            proc = subprocess.run(["ip", "-o", "addr"], capture_output=True, text=True, timeout=4)
            for line in proc.stdout.splitlines():
                m = re.match(r"^\d+:\s+([^\s:]+)\s+(inet6?)\s+([^\s/]+)/(\d+)\s+scope\s+(\S+)", line.strip())
                if not m:
                    continue
                ifname, family, addr, prefix, scope = m.groups()
                entry = parsed_by_name.setdefault(
                    ifname,
                    {"name": ifname, "ipv4": [], "ipv6": [], "type": _classify_interface(ifname)},
                )
                info = {"address": addr, "prefix": int(prefix), "scope": scope}
                if family == "inet":
                    entry["ipv4"].append(info)
                else:
                    entry["ipv6"].append(info)
        except Exception:
            pass

    if not parsed_by_name and Path("/proc/net/dev").exists():
        try:
            for line in Path("/proc/net/dev").read_text(encoding="utf-8").splitlines()[2:]:
                if ":" in line:
                    ifname = line.split(":", 1)[0].strip()
                    parsed_by_name[ifname] = {
                        "name": ifname,
                        "ipv4": [],
                        "ipv6": [],
                        "type": _classify_interface(ifname),
                    }
        except Exception:
            pass

    for entry in parsed_by_name.values():
        interfaces.append(entry)
    return interfaces


def _classify_interface(name: str) -> str:
    low = name.lower()
    if low == "lo":
        return "loopback"
    if low.startswith(("tun", "tap", "wg", "ppp", "utun")):
        return "vpn_tunnel"
    if low.startswith(("rmnet", "ccmni", "wwan", "pdp")):
        return "mobile_cellular"
    if low.startswith(("wlan", "wl")):
        return "wifi"
    return "ethernet_virtual"


def detect_vpn_tools() -> Dict[str, Any]:
    tools = {name: bool(shutil.which(name)) for name in ("wg", "openvpn", "tailscale", "tor", "ssh")}
    interfaces = scan_network_interfaces()
    active_tunnels = [i["name"] for i in interfaces if i["type"] == "vpn_tunnel"]
    return {
        "tools": tools,
        "active_tunnel_interfaces": active_tunnels,
        "has_tun_device": Path("/dev/net/tun").exists(),
    }


async def probe_http_egress(
    proxy_url: str = "",
    local_address: str = "",
    force_direct: bool = False,
    samples: int = 3,
    target_check_url: str = TARGET_URL,
) -> Dict[str, Any]:
    proxy = None if force_direct else (_normalize_proxy_url(proxy_url) or None)
    trust_env = not force_direct and not bool(proxy)

    transport_kwargs: Dict[str, Any] = {}
    if local_address:
        transport_kwargs["local_address"] = local_address

    ip_samples: List[str] = []
    latencies: List[float] = []
    errors: List[str] = []
    danael_reachable = False
    danael_status: Optional[int] = None

    async with httpx.AsyncClient(
        proxy=proxy,
        trust_env=trust_env,
        timeout=8.0,
        follow_redirects=True,
        transport=httpx.AsyncHTTPTransport(proxy=proxy, **transport_kwargs) if local_address else None,
    ) as client:
        for _ in range(samples):
            t0 = time.perf_counter()
            try:
                r = await client.get("https://api.ipify.org?format=json")
                ms = round((time.perf_counter() - t0) * 1000, 2)
                if r.status_code == 200:
                    ip = str(r.json().get("ip", "")).strip()
                    if ip:
                        ip_samples.append(ip)
                        latencies.append(ms)
                else:
                    errors.append(f"ipify HTTP {r.status_code}")
            except Exception as exc:
                errors.append(str(exc))

        try:
            r_target = await client.get(target_check_url)
            danael_status = r_target.status_code
            danael_reachable = r_target.status_code < 400
        except Exception as exc:
            errors.append(f"danael.fun: {exc}")

    success_rate = round((len(latencies) / samples) * 100.0, 1) if samples > 0 else 0.0
    avg_ms = round(sum(latencies) / len(latencies), 2) if latencies else None
    min_ms = round(min(latencies), 2) if latencies else None
    max_ms = round(max(latencies), 2) if latencies else None
    jitter_ms = round(max_ms - min_ms, 2) if (min_ms is not None and max_ms is not None) else None

    return {
        "ok": len(latencies) > 0 and danael_reachable,
        "ip": ip_samples[-1] if ip_samples else "",
        "ips_observed": ip_samples,
        "latency_ms": avg_ms,
        "min_ms": min_ms,
        "max_ms": max_ms,
        "jitter_ms": jitter_ms,
        "stability_pct": success_rate,
        "danael_reachable": danael_reachable,
        "danael_status": danael_status,
        "error": errors[0] if errors and not latencies else (errors[-1] if not danael_reachable and errors else ""),
    }


async def probe_ipv6_connectivity() -> Dict[str, Any]:
    danael_aaaa: List[str] = []
    dns_error = ""
    try:
        infos = socket.getaddrinfo("danael.fun", 443, socket.AF_INET6)
        danael_aaaa = sorted({info[4][0] for info in infos})
    except Exception as exc:
        dns_error = str(exc)

    ipv6_ip = ""
    v6_latency = None
    v6_error = ""
    try:
        transport = httpx.AsyncHTTPTransport(local_address="::")
        async with httpx.AsyncClient(transport=transport, trust_env=False, timeout=5.0) as client:
            t0 = time.perf_counter()
            r = await client.get("https://api64.ipify.org?format=json")
            v6_latency = round((time.perf_counter() - t0) * 1000, 2)
            if r.status_code == 200:
                candidate = str(r.json().get("ip", "")).strip()
                if ":" in candidate:
                    ipv6_ip = candidate
                else:
                    v6_error = f"Réponse IPv4 uniquement ({candidate})"
    except Exception as exc:
        v6_error = str(exc)

    return {
        "ipv6_egress_ok": bool(ipv6_ip),
        "ipv6_ip": ipv6_ip,
        "latency_ms": v6_latency,
        "egress_error": v6_error,
        "danael_has_aaaa": len(danael_aaaa) > 0,
        "danael_aaaa": danael_aaaa,
        "danael_dns_error": dns_error,
    }


async def run_full_ip_study(configs: Dict[str, Any]) -> Dict[str, Any]:
    env_info = detect_environment()
    interfaces = scan_network_interfaces()
    vpn_info = detect_vpn_tools()
    env_http_proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or ""

    # Test 1: Connexion directe IPv4 (or sandbox direct)
    direct_res = await probe_http_egress(force_direct=True, samples=3)
    if not direct_res["ok"] and env_http_proxy:
        # In sandboxed environments where raw egress is via env HTTP_PROXY
        direct_via_env = await probe_http_egress(force_direct=False, samples=3)
        direct_res["sandbox_note"] = "Trafic direct bloqué par le pare-feu sandbox; sortie via proxy HTTP système."
        if direct_via_env["ok"] and not direct_res["ok"]:
            direct_res = {**direct_via_env, "sandbox_routed_via_env_proxy": True}

    results: List[Dict[str, Any]] = []

    def add_row(
        method_id: str,
        label: str,
        probe: Dict[str, Any],
        availability: str,
        android_compat: str,
        termux_compat: str,
        resource_cost: str,
        test_result: str,
        details: str,
        configured: bool = True,
    ) -> None:
        results.append(
            {
                "method_id": method_id,
                "method": label,
                "configured": configured,
                "public_ip": probe.get("ip") or "—",
                "latency_ms": probe.get("latency_ms"),
                "jitter_ms": probe.get("jitter_ms"),
                "stability_pct": probe.get("stability_pct", 0.0),
                "danael_reachable": bool(probe.get("danael_reachable")),
                "availability": availability,
                "android_compat": android_compat,
                "termux_compat": termux_compat,
                "resource_cost": resource_cost,
                "test_result": test_result,
                "details": details,
            }
        )

    # 1. Connexion directe IPv4
    add_row(
        method_id="direct_ipv4",
        label="Connexion directe (IPv4)",
        probe=direct_res,
        availability="Disponible" if direct_res["ok"] else "Indisponible",
        android_compat="Native (Wi-Fi / 4G-5G)",
        termux_compat="Native Python (httpx)",
        resource_cost=f"Très faible ({_rss_mb()} Mo)",
        test_result="SUCCÈS" if direct_res["ok"] else f"ÉCHEC ({direct_res.get('error', '')})",
        details="1 seule IP publique par interface active ; soumise à la limite 1 compte/IP de danael.fun.",
        configured=True,
    )

    # 2. Proxy HTTP
    http_proxy_url = (configs.get("http_proxy") or "").strip() or env_http_proxy
    if http_proxy_url:
        http_res = await probe_http_egress(proxy_url=http_proxy_url, samples=3)
        add_row(
            method_id="http_proxy",
            label="Proxy HTTP",
            probe=http_res,
            availability="Disponible" if http_res["ok"] else "Indisponible",
            android_compat="Native",
            termux_compat="Native Python (httpx proxy)",
            resource_cost="Faible",
            test_result="SUCCÈS" if http_res["ok"] else f"ÉCHEC ({http_res.get('error', '')})",
            details=f"Sortie testée via {urlparse(_normalize_proxy_url(http_proxy_url)).hostname}:{urlparse(_normalize_proxy_url(http_proxy_url)).port or 80}.",
            configured=True,
        )
    else:
        add_row(
            method_id="http_proxy",
            label="Proxy HTTP",
            probe={},
            availability="Non configuré",
            android_compat="Native",
            termux_compat="Native Python",
            resource_cost="Faible",
            test_result="NON CONFIGURÉ",
            details="Renseignez un proxy http:// dans le testeur pour exécuter la mesure réelle.",
            configured=False,
        )

    # 3. Proxy HTTPS
    https_proxy_url = (configs.get("https_proxy") or "").strip()
    if https_proxy_url:
        https_res = await probe_http_egress(proxy_url=https_proxy_url, samples=3)
        add_row(
            method_id="https_proxy",
            label="Proxy HTTPS",
            probe=https_res,
            availability="Disponible" if https_res["ok"] else "Indisponible",
            android_compat="Native",
            termux_compat="Native Python (TLS)",
            resource_cost="Faible",
            test_result="SUCCÈS" if https_res["ok"] else f"ÉCHEC ({https_res.get('error', '')})",
            details="Tunnel TLS chiffré vers le proxy puis CONNECT vers danael.fun.",
            configured=True,
        )
    else:
        add_row(
            method_id="https_proxy",
            label="Proxy HTTPS",
            probe={},
            availability="Non configuré",
            android_compat="Native",
            termux_compat="Native Python (TLS)",
            resource_cost="Faible",
            test_result="NON CONFIGURÉ",
            details="Aucun proxy https:// configuré pour le test réel.",
            configured=False,
        )

    # 4. Proxy SOCKS5 (user proxy or local port 1080 / 9050 check)
    socks_url = (configs.get("socks5_proxy") or "").strip()
    if not socks_url:
        for port in (1080, 9050):
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=0.4)
                s.close()
                socks_url = f"socks5://127.0.0.1:{port}"
                break
            except Exception:
                pass

    if socks_url:
        socks_res = await probe_http_egress(proxy_url=socks_url, samples=3)
        add_row(
            method_id="socks5_proxy",
            label="Proxy SOCKS5",
            probe=socks_res,
            availability="Disponible" if socks_res["ok"] else "Indisponible",
            android_compat="Native (socksio/httpx)",
            termux_compat="Native Python (+ Tor/SSH -D)",
            resource_cost="Faible",
            test_result="SUCCÈS" if socks_res["ok"] else f"ÉCHEC ({socks_res.get('error', '')})",
            details=f"Test réel via {socks_url}. Supporte TCP + résolution DNS distante (socks5h).",
            configured=True,
        )
    else:
        add_row(
            method_id="socks5_proxy",
            label="Proxy SOCKS5",
            probe={},
            availability="Non configuré (ports 1080/9050 fermés)",
            android_compat="Native (httpx[socks])",
            termux_compat="Native Python",
            resource_cost="Faible",
            test_result="NON CONFIGURÉ",
            details="Aucun démon SOCKS5 local (1080/9050) ni proxy SOCKS5 saisi.",
            configured=False,
        )

    # 5. VPN
    has_active_vpn = len(vpn_info["active_tunnel_interfaces"]) > 0
    if has_active_vpn:
        vpn_ip = ""
        for iface in interfaces:
            if iface["name"] in vpn_info["active_tunnel_interfaces"] and iface["ipv4"]:
                vpn_ip = iface["ipv4"][0]["address"]
        vpn_probe = await probe_http_egress(local_address=vpn_ip, samples=2) if vpn_ip else direct_res
        add_row(
            method_id="vpn_tunnel",
            label="VPN (WireGuard / OpenVPN)",
            probe=vpn_probe,
            availability="Disponible",
            android_compat="Via App VPN Android (VpnService)",
            termux_compat="Hérite de tun0 (root requis dans Termux seul)",
            resource_cost="Moyenne (chiffrement noyau/app)",
            test_result="SUCCÈS",
            details=f"Interfaces tunnel détectées : {', '.join(vpn_info['active_tunnel_interfaces'])}.",
            configured=True,
        )
    else:
        add_row(
            method_id="vpn_tunnel",
            label="VPN (WireGuard / OpenVPN)",
            probe={},
            availability="Absent (aucun tun0/wg0 actif)",
            android_compat="Via App VPN Android uniquement",
            termux_compat="Limité sans root (pas de /dev/net/tun)",
            resource_cost="Moyenne",
            test_result="INCOMPATIBLE DANS TERMUX SEUL" if not vpn_info["has_tun_device"] else "NON ACTIF",
            details="Android interdit à Termux non-root de monter tun0/wg0. Utiliser l'app Android WireGuard/OpenVPN en amont.",
            configured=False,
        )

    # 6. Proxy résidentiel
    res_proxy = (configs.get("residential_proxy") or "").strip()
    if res_proxy:
        r_res = await probe_http_egress(proxy_url=res_proxy, samples=3)
        add_row(
            method_id="residential_proxy",
            label="Proxy résidentiel",
            probe=r_res,
            availability="Disponible" if r_res["ok"] else "Indisponible",
            android_compat="Native via HTTP/SOCKS5",
            termux_compat="Native Python",
            resource_cost="Faible",
            test_result="SUCCÈS" if r_res["ok"] else f"ÉCHEC ({r_res.get('error', '')})",
            details="Trafic acheminé via IP résidentielle fournie par l'utilisateur.",
            configured=True,
        )
    else:
        add_row(
            method_id="residential_proxy",
            label="Proxy résidentiel",
            probe={},
            availability="Non configuré (fournisseur payant)",
            android_compat="Native via HTTP/SOCKS5",
            termux_compat="Native Python",
            resource_cost="Faible",
            test_result="NON CONFIGURÉ",
            details="Nécessite un identifiant proxy résidentiel autorisé.",
            configured=False,
        )

    # 7. Proxy mobile 4G/5G
    mob_proxy = (configs.get("mobile_4g_5g_proxy") or "").strip()
    cellular_ifaces = [i["name"] for i in interfaces if i["type"] == "mobile_cellular"]
    if mob_proxy:
        m_res = await probe_http_egress(proxy_url=mob_proxy, samples=3)
        add_row(
            method_id="mobile_4g_5g_proxy",
            label="Proxy mobile 4G/5G",
            probe=m_res,
            availability="Disponible" if m_res["ok"] else "Indisponible",
            android_compat="Native (ou données mobiles Android)",
            termux_compat="Native Python",
            resource_cost="Faible",
            test_result="SUCCÈS" if m_res["ok"] else f"ÉCHEC ({m_res.get('error', '')})",
            details="Proxy 4G/5G configuré et testé.",
            configured=True,
        )
    else:
        add_row(
            method_id="mobile_4g_5g_proxy",
            label="Proxy mobile 4G/5G",
            probe=direct_res if cellular_ifaces else {},
            availability="Interface cellulaire détectée" if cellular_ifaces else "Non configuré",
            android_compat="Native (bascule Mode Avion sur Android)",
            termux_compat="Native si données mobiles actives",
            resource_cost="Faible",
            test_result="DISPONIBLE EN LOCAL" if cellular_ifaces else "NON CONFIGURÉ",
            details=(
                f"Interface cellulaire détectée ({', '.join(cellular_ifaces)})."
                if cellular_ifaces
                else "Aucun proxy 4G/5G saisi et aucune interface rmnet/ccmni détectée dans cet environnement."
            ),
            configured=bool(cellular_ifaces),
        )

    # 8. Rotation IP proposée par un fournisseur
    rot_proxy = (configs.get("rotation_proxy") or "").strip()
    rot_url = (configs.get("rotation_trigger_url") or "").strip()
    if rot_proxy:
        p1 = await probe_http_egress(proxy_url=rot_proxy, samples=1)
        if rot_url:
            try:
                async with httpx.AsyncClient(timeout=8.0) as c:
                    await c.get(rot_url)
                await asyncio.sleep(1.5)
            except Exception:
                pass
        p2 = await probe_http_egress(proxy_url=rot_proxy, samples=1)
        changed = bool(p1.get("ip") and p2.get("ip") and p1["ip"] != p2["ip"])
        combined = {
            **p2,
            "ip": f"{p1.get('ip') or '?'} -> {p2.get('ip') or '?'}",
            "stability_pct": 100.0 if (p1["ok"] and p2["ok"]) else 50.0 if (p1["ok"] or p2["ok"]) else 0.0,
        }
        add_row(
            method_id="provider_ip_rotation",
            label="Rotation IP fournisseur",
            probe=combined,
            availability="Rotation vérifiée" if changed else ("IP inchangée" if p2["ok"] else "Indisponible"),
            android_compat="Native via API/Proxy",
            termux_compat="Native Python",
            resource_cost="Faible",
            test_result="SUCCÈS (IP changée)" if changed else ("PARTIEL (même IP)" if p2["ok"] else "ÉCHEC"),
            details=f"Test en 2 requêtes consécutives : IP1={p1.get('ip')}, IP2={p2.get('ip')}.",
            configured=True,
        )
    else:
        add_row(
            method_id="provider_ip_rotation",
            label="Rotation IP fournisseur",
            probe={},
            availability="Non configuré",
            android_compat="Native",
            termux_compat="Native Python",
            resource_cost="Faible",
            test_result="NON CONFIGURÉ",
            details="Renseignez un proxy rotatif + URL de rotation fournisseur pour mesurer le changement réel d'IP.",
            configured=False,
        )

    # 9. Gestion de plusieurs connexions réseau (multi-interfaces)
    routable_ifaces = [
        i for i in interfaces
        if i["type"] != "loopback" and any(a["scope"] == "global" for a in i["ipv4"])
    ]
    iface_names = [f"{i['name']} ({i['ipv4'][0]['address']})" for i in routable_ifaces]
    add_row(
        method_id="multi_network_connections",
        label="Multi-connexions réseau (interfaces)",
        probe=direct_res if len(routable_ifaces) >= 1 else {},
        availability=f"{len(routable_ifaces)} interface(s) IPv4 globale(s)",
        android_compat="Android ferme Wi-Fi ou 4G par défaut (1 route active)",
        termux_compat="Limité (Android routage unique sans root)",
        resource_cost="Faible",
        test_result="PARTIEL (1 seule route)" if len(routable_ifaces) <= 1 else "SUCCÈS",
        details=(
            f"Interfaces détectées : {', '.join(iface_names) or 'aucune globale'}. "
            "Sous Android/Termux, la bascule Wi-Fi <-> 4G ne donne pas 2 routes simultanées sans root."
        ),
        configured=True,
    )

    # 10. Gestion de plusieurs sorties réseau (pool de sessions)
    extra_proxies = [p for p in (configs.get("extra_egress_proxies") or []) if str(p).strip()]
    pool_candidates = [http_proxy_url, https_proxy_url, socks_url, res_proxy, mob_proxy, rot_proxy] + extra_proxies
    unique_proxies = list(dict.fromkeys([_normalize_proxy_url(p) for p in pool_candidates if p]))
    pool_ips = set()
    if direct_res.get("ip"):
        pool_ips.add(direct_res["ip"])
    pool_ok = 1 if direct_res["ok"] else 0
    pool_latencies = [direct_res["latency_ms"]] if direct_res.get("latency_ms") else []

    for px in unique_proxies[:4]:
        pr = await probe_http_egress(proxy_url=px, samples=1)
        if pr["ok"]:
            pool_ok += 1
            if pr.get("ip"):
                pool_ips.add(pr["ip"])
            if pr.get("latency_ms"):
                pool_latencies.append(pr["latency_ms"])

    add_row(
        method_id="multi_egress_routing",
        label="Multi-sorties réseau (Pool sessions)",
        probe={
            "ip": f"{len(pool_ips)} IP distincte(s) ({', '.join(sorted(pool_ips)) or '—'})",
            "latency_ms": round(sum(pool_latencies) / len(pool_latencies), 2) if pool_latencies else None,
            "jitter_ms": None,
            "stability_pct": 100.0 if pool_ok > 0 else 0.0,
            "danael_reachable": pool_ok > 0,
        },
        availability=f"{pool_ok} sortie(s) active(s)",
        android_compat="Native",
        termux_compat="Native Python (1 client httpx isolé / session)",
        resource_cost="Faible",
        test_result="SUCCÈS" if len(pool_ips) >= 2 else ("DISPONIBLE (1 IP active)" if pool_ok >= 1 else "ÉCHEC"),
        details="Permet d'isoler cookies + sortie proxy/réseau par session utilisateur sans mélange.",
        configured=True,
    )

    # 11. IPv6
    v6_res = await probe_ipv6_connectivity()
    v6_ok = v6_res["ipv6_egress_ok"] and v6_res["danael_has_aaaa"]
    add_row(
        method_id="ipv6_egress",
        label="IPv6 (lorsque disponible)",
        probe={
            "ip": v6_res["ipv6_ip"] or "Aucune route IPv6",
            "latency_ms": v6_res["latency_ms"],
            "jitter_ms": None,
            "stability_pct": 100.0 if v6_res["ipv6_egress_ok"] else 0.0,
            "danael_reachable": v6_ok,
        },
        availability="IPv6 actif" if v6_res["ipv6_egress_ok"] else "Indisponible",
        android_compat="Dépend opérateur mobile",
        termux_compat="Native si IPv6 routable",
        resource_cost="Très faible",
        test_result="INCOMPATIBLE (danael.fun sans enregistrement AAAA)" if not v6_res["danael_has_aaaa"] else ("SUCCÈS" if v6_ok else "ÉCHEC"),
        details=(
            f"Route IPv6 sortante: {'OK' if v6_res['ipv6_egress_ok'] else v6_res['egress_error']} | "
            f"DNS AAAA danael.fun: {'OUI' if v6_res['danael_has_aaaa'] else 'NON (' + (v6_res['danael_dns_error'] or 'IPv4 uniquement') + ')'}."
        ),
        configured=True,
    )

    # Sélection automatique selon disponibilité, latence, stabilité, compatibilité, fiabilité
    recommended = select_best_method(results)

    return {
        "ran_at": time.time(),
        "environment": env_info,
        "interfaces": interfaces,
        "vpn_tools": vpn_info,
        "recommended_method": recommended,
        "results": results,
    }


def select_best_method(results: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    direct_row = next((r for r in results if r["method_id"] == "direct_ipv4"), None)
    direct_ip = direct_row.get("public_ip") if direct_row else ""

    eligible: List[Dict[str, Any]] = []
    for row in results:
        if not row.get("danael_reachable"):
            continue
        if row.get("test_result", "").startswith(("ÉCHEC", "NON CONFIGURÉ", "INCOMPATIBLE")):
            continue
        latency = row.get("latency_ms") or 9999.0
        stability = row.get("stability_pct") or 0.0
        termux_bonus = 20.0 if "Native" in row.get("termux_compat", "") else 0.0
        android_bonus = 15.0 if "Native" in row.get("android_compat", "") else 0.0
        has_distinct_ip = bool(
            row.get("public_ip")
            and direct_ip
            and row.get("public_ip") != direct_ip
            and row["method_id"] != "multi_egress_routing"
        )
        ip_diversity_bonus = (
            25.0
            if (row.get("test_result") == "SUCCÈS (IP changée)" or has_distinct_ip)
            else 0.0
        )
        direct_simplicity_bonus = 5.0 if row["method_id"] == "direct_ipv4" else 0.0
        score = round(
            stability + termux_bonus + android_bonus + ip_diversity_bonus + direct_simplicity_bonus - (latency * 0.1),
            2,
        )
        eligible.append({**row, "selection_score": score})

    if not eligible:
        return None
    eligible.sort(key=lambda r: r["selection_score"], reverse=True)
    winner = eligible[0]
    for row in results:
        row["auto_selected"] = row["method_id"] == winner["method_id"]
    return {
        "method_id": winner["method_id"],
        "method": winner["method"],
        "score": winner["selection_score"],
        "public_ip": winner["public_ip"],
        "latency_ms": winner["latency_ms"],
        "stability_pct": winner["stability_pct"],
        "reason": (
            f"Sélectionnée automatiquement : disponible sur danael.fun, compatible Android/Termux "
            f"({winner['termux_compat']}), stabilité {winner['stability_pct']}%, latence {winner['latency_ms']} ms."
        ),
    }


async def measure_tls_latency(domain: str, port: int = 443, samples: int = 3) -> Dict[str, Any]:
    ssl_ctx = ssl.create_default_context()
    timings: List[float] = []
    errors: List[str] = []

    for _ in range(samples):
        writer = None
        try:
            t0 = time.perf_counter()
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(domain, port, ssl=ssl_ctx, server_hostname=domain),
                timeout=3.0,
            )
            timings.append(round((time.perf_counter() - t0) * 1000, 2))
        except Exception as exc:
            errors.append(str(exc))
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    if not timings:
        return {"reachable": False, "min_ms": None, "avg_ms": None, "samples": [], "error": errors[0] if errors else "Unreachable"}
    return {
        "reachable": True,
        "min_ms": round(min(timings), 2),
        "avg_ms": round(sum(timings) / len(timings), 2),
        "samples": timings,
        "error": "",
    }


async def fetch_server_mbps(server_key: str, proxy_url: str = "") -> Optional[float]:
    proxy = _normalize_proxy_url(proxy_url) or None
    try:
        async with httpx.AsyncClient(proxy=proxy, timeout=3.5, follow_redirects=True) as client:
            resp = await client.get(DANAEL_MBPS_URL, params={"server": server_key})
            if resp.status_code == 200:
                val = resp.json().get("mbps")
                if val is not None:
                    return round(float(val), 2)
    except Exception:
        return None
    return None


async def benchmark_servers(
    servers: Optional[List[Dict[str, Any]]] = None,
    proxy_url: str = "",
    samples: int = 3,
    include_mbps: bool = True,
) -> List[Dict[str, Any]]:
    candidates = servers if servers else [dict(s) for s in KNOWN_SERVERS]

    async def probe_one(srv: Dict[str, Any]) -> Dict[str, Any]:
        key = srv["key"]
        domain = srv["domain"]
        port = int(srv.get("port", 443))
        if include_mbps:
            tls_res, mbps = await asyncio.gather(
                measure_tls_latency(domain, port=port, samples=samples),
                fetch_server_mbps(key, proxy_url=proxy_url),
            )
        else:
            tls_res = await measure_tls_latency(domain, port=port, samples=samples)
            mbps = None
        weekly_used = srv.get("weekly_used")
        weekly_limit = srv.get("weekly_limit")
        quota_available = True if (weekly_used is None or not weekly_limit) else (weekly_used < weekly_limit)
        available = bool(tls_res["reachable"] and quota_available)
        avg_ms = tls_res["avg_ms"]
        score = round(avg_ms + (mbps or 0.0) * 0.35, 2) if (available and avg_ms is not None) else None
        return {
            **srv,
            "available": available,
            "reachable": tls_res["reachable"],
            "quota_available": quota_available,
            "latency_ms": avg_ms,
            "min_latency_ms": tls_res["min_ms"],
            "latency_samples": tls_res["samples"],
            "mbps": mbps,
            "score": score,
            "error": tls_res["error"],
        }

    results = await asyncio.gather(*(probe_one(s) for s in candidates))
    results.sort(key=lambda r: (0 if r["available"] else 1, r["score"] if r["score"] is not None else 999999.0))
    for i, r in enumerate(results):
        r["recommended"] = i == 0 and bool(r["available"])
    return results

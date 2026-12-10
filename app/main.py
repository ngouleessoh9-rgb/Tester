import asyncio
import csv
import io
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.bot import bot_runner, rotate_user_agent
from app.config import PROVIDER_RESTRICTIONS, detect_environment
from app.ip_study import benchmark_servers, probe_http_egress, run_full_ip_study
from app.proxy_harvester import auto_harvester
from app.storage import parse_proxies_input, storage

STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(title="Danael Automation Suite", version="2.0.0")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class ConnectionManager:
    def __init__(self) -> None:
        self.clients: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.clients.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.clients.discard(ws)

    async def broadcast(self, payload: Dict[str, Any]) -> None:
        dead: List[WebSocket] = []
        message = json.dumps(payload, ensure_ascii=False)
        for ws in list(self.clients):
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


ws_manager = ConnectionManager()


async def _on_bot_log(level: str, message: str, operation_id: Optional[int]) -> None:
    await ws_manager.broadcast(
        {
            "type": "log",
            "level": level,
            "message": message,
            "operation_id": operation_id,
            "created_at": time.time(),
            "runner": {
                "running": bot_runner.running,
                "step": bot_runner.current_step,
                "operation_id": bot_runner.current_operation_id,
                "last_created_account": bot_runner.last_created_account,
                "last_duration_sec": bot_runner.last_duration_sec,
            },
        }
    )


bot_runner.register_log_callback(_on_bot_log)
auto_harvester.register_logger(lambda lvl, msg: bot_runner.emit_log(lvl, msg))


@app.on_event("startup")
async def _on_startup() -> None:
    auto_harvester.ensure_refresh_loop()
    fresh = [
        p for p in storage.list_proxies()
        if not p.get("restricted")
        and p.get("status") == "Disponible"
        and not storage.is_ip_recently_used(p.get("last_public_ip", ""))
    ]
    if len(fresh) < 4 and not auto_harvester.discovering:
        auto_harvester.start_discovery(target_alive=6, max_candidates=360, replace_dead=True)


class StartBotRequest(BaseModel):
    session_id: int
    username: str = ""
    password: str = ""
    preferred_server: str = "auto"


class AutoCreateRequest(BaseModel):
    username: str = ""
    password: str = ""
    preferred_server: str = "auto"


class CreateSessionRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=60)
    method_type: str = "direct_ipv4"
    proxy_url: str = ""
    local_address: str = ""
    rotation_url: str = ""
    user_agent: str = ""
    notes: str = ""


class NextSessionRequest(BaseModel):
    session_name: str = ""
    method_type: str = "direct_ipv4"
    proxy_url: str = ""
    rotation_url: str = ""
    username: str = ""
    password: str = ""
    preferred_server: str = "auto"
    use_pool: bool = True
    auto_discover_if_empty: bool = True


class BatchBotRequest(BaseModel):
    preferred_server: str = "auto"
    delay_seconds: float = 2.0


class ProxyPoolImportRequest(BaseModel):
    raw_text: str = ""
    replace: bool = True


class ProxyDiscoverRequest(BaseModel):
    target_alive: int = 5
    max_candidates: int = 360
    replace_dead: bool = True


class AutoRefreshConfigRequest(BaseModel):
    enabled: bool = False
    interval_seconds: int = 300
    target_alive: int = 5
    max_candidates: int = 360


class SaveAccountRequest(BaseModel):
    username: str
    full_username: str
    password: str
    server_key: str = "usa"
    server_name: str = "USA"
    server_city: str = ""
    server_address: str = ""
    port: str = "80/443"
    protocol: str = "SSH WebSocket / VMESS / VLESS"
    ssh_payload: str = ""
    vmess_uri: str = ""
    vless_uri: str = ""
    raw_response: str = ""
    expires_at: str = "4 days"
    public_ip_used: str = ""
    session_name: str = "Script externe"
    method_type: str = "playwright"


class MethodConfigRequest(BaseModel):
    http_proxy: str = ""
    https_proxy: str = ""
    socks5_proxy: str = ""
    residential_proxy: str = ""
    mobile_4g_5g_proxy: str = ""
    rotation_proxy: str = ""
    rotation_trigger_url: str = ""
    extra_egress_proxies: List[str] = Field(default_factory=list)


class SupabaseConfigRequest(BaseModel):
    url: str = ""
    key: str = ""
    enabled: bool = False


@app.get("/")
async def serve_dashboard() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/api/health")
async def health() -> Dict[str, Any]:
    return {
        "ok": True,
        "storage": "json",
        "environment": detect_environment(),
        "running": bot_runner.running,
        "step": bot_runner.current_step,
    }


@app.get("/api/state")
async def get_state() -> Dict[str, Any]:
    return {
        "runner": {
            "running": bot_runner.running,
            "current_operation_id": bot_runner.current_operation_id,
            "current_step": bot_runner.current_step,
            "last_created_account": bot_runner.last_created_account,
            "last_duration_sec": bot_runner.last_duration_sec,
        },
        "storage_mode": "Stockage local JSON",
        "environment": detect_environment(),
        "restrictions": PROVIDER_RESTRICTIONS,
        "servers": bot_runner.last_benchmark,
        "ip_study": storage.get_ip_study(),
        "method_configs": storage.get_method_configs(),
        "supabase": {
            **storage.get_supabase_config(),
            "key": "***" if storage.get_supabase_config().get("key") else "",
        },
        "sessions": storage.list_sessions(),
        "proxies": storage.list_proxies(),
        "proxy_discovery": {
            "discovering": auto_harvester.discovering,
            "status_text": auto_harvester.status_text,
            "config": storage.get_auto_pool_config(),
        },
        "accounts": storage.list_accounts(),
        "operations": storage.list_operations(),
        "logs": storage.list_logs(),
    }


@app.post("/api/ip-study/run")
async def execute_ip_study(configs: Optional[MethodConfigRequest] = None) -> Dict[str, Any]:
    if configs is not None:
        storage.update_method_configs(configs.model_dump())
    current_cfg = storage.get_method_configs()
    await bot_runner.emit_log("INFO", "Lancement de l'étude réseau réelle sur les 11 méthodes IP...")
    study = await run_full_ip_study(current_cfg)
    storage.save_ip_study(study)
    rec = study.get("recommended_method")
    if rec:
        await bot_runner.emit_log("INFO", f"Méthode IP sélectionnée automatiquement : {rec['method']} ({rec['latency_ms']} ms)")
    else:
        await bot_runner.emit_log("WARNING", "Aucune méthode IP éligible détectée lors de l'étude.")
    return study


@app.get("/api/servers/test")
async def test_servers(
    session_id: Optional[int] = Query(default=None),
    quick: bool = Query(default=False),
) -> Dict[str, Any]:
    try:
        if quick:
            session = storage.get_session(session_id) if session_id else None
            proxy_url = session.get("proxy_url", "") if session else ""
            benchmarked = await benchmark_servers(proxy_url=proxy_url)
            bot_runner.last_benchmark = benchmarked
            best = next((s for s in benchmarked if s.get("available")), None)
            return {"servers": benchmarked, "best_server": best, "mode": "direct_probe"}
        return await bot_runner.inspect_and_benchmark(session_id=session_id)
    except Exception as exc:
        await bot_runner.emit_log("ERROR", f"Erreur test serveurs : {exc}")
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/api/bot/start")
async def start_bot(req: StartBotRequest) -> Dict[str, Any]:
    try:
        op_id = bot_runner.start_creation(
            session_id=req.session_id,
            custom_username=req.username,
            custom_password=req.password,
            preferred_server=req.preferred_server,
        )
        return {"ok": True, "operation_id": op_id}
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/bot/auto-create")
async def auto_create_account(req: Optional[AutoCreateRequest] = None) -> Dict[str, Any]:
    r = req or AutoCreateRequest()
    try:
        op_id = bot_runner.start_auto_until_success(
            custom_username=r.username,
            custom_password=r.password,
            preferred_server=r.preferred_server,
        )
        return {"ok": True, "operation_id": op_id}
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/bot/stop")
async def stop_bot() -> Dict[str, Any]:
    stopped = await bot_runner.stop_creation()
    return {"ok": True, "stopped": stopped}


@app.post("/api/bot/next-session")
async def start_next_session(req: NextSessionRequest) -> Dict[str, Any]:
    if bot_runner.running:
        raise HTTPException(status_code=409, detail="Une opération est déjà en cours.")

    sessions = storage.list_sessions()
    idx = len(sessions) + 1
    chosen_proxy = req.proxy_url.strip()
    chosen_method = req.method_type
    notes = "Session réseau isolée créée pour un nouvel utilisateur"

    if not chosen_proxy and req.use_pool:
        pooled = storage.pop_next_proxy(only_fresh=True)
        if not pooled and req.auto_discover_if_empty:
            await bot_runner.emit_log("INFO", "Aucun proxy vierge dans le pool — recherche automatique via ProxyScrape v4 / Monosans / Vakhov...")
            await auto_harvester.discover_now(target_alive=3, max_candidates=360, replace_dead=True)
            pooled = storage.pop_next_proxy(only_fresh=True) or storage.pop_next_proxy(only_fresh=False)
        if pooled:
            chosen_proxy = pooled["url"]
            proto = pooled.get("protocol", "http")
            chosen_method = f"{proto}_proxy" if proto in ("http", "https", "socks5") else "multi_egress_routing"
            notes = f"Rotation automatique depuis le pool ({pooled['label']})"

    name = req.session_name.strip() or f"Session #{idx}"
    ua = rotate_user_agent()
    session = storage.create_session(
        name=name,
        method_type=chosen_method,
        proxy_url=chosen_proxy,
        rotation_url=req.rotation_url,
        user_agent=ua,
        notes=notes,
    )
    await bot_runner.emit_log(
        "INFO",
        f"Nouvelle session réseau isolée : {session['name']}" + (f" via {chosen_proxy}" if chosen_proxy else ""),
    )
    op_id = bot_runner.start_creation(
        session_id=session["id"],
        custom_username=req.username,
        custom_password=req.password,
        preferred_server=req.preferred_server,
    )
    return {"ok": True, "operation_id": op_id, "session": session}


@app.post("/api/bot/batch")
async def start_batch_bot(req: BatchBotRequest) -> Dict[str, Any]:
    try:
        op_id = bot_runner.start_batch(
            preferred_server=req.preferred_server,
            delay_seconds=req.delay_seconds,
        )
        return {"ok": True, "operation_id": op_id}
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/proxies")
async def get_proxies() -> List[Dict[str, Any]]:
    return storage.list_proxies()


@app.post("/api/proxies")
async def save_proxies(req: ProxyPoolImportRequest) -> Dict[str, Any]:
    entries = parse_proxies_input(req.raw_text)
    if req.raw_text.strip() and not entries:
        raise HTTPException(
            status_code=400,
            detail="Aucun proxy valide détecté (format attendu : http://user:pass@ip:port, socks5://ip:port, ip:port ou JSON).",
        )
    pool = storage.set_proxies(entries, replace=req.replace)
    await bot_runner.emit_log("INFO", f"Pool de proxies mis à jour ({len(pool)} entrée(s) dans data/proxies.json).")
    return {"ok": True, "count": len(pool), "proxies": pool}


@app.post("/api/proxies/test")
async def test_proxies_pool() -> Dict[str, Any]:
    pool = storage.list_proxies()
    if not pool:
        raise HTTPException(status_code=400, detail="Aucun proxy configuré dans le pool.")

    await bot_runner.emit_log("INFO", f"Test réel de connectivité sur {len(pool)} proxy(s)...")

    async def probe_one(entry: Dict[str, Any]) -> Dict[str, Any]:
        res = await probe_http_egress(proxy_url=entry["url"], samples=1)
        if res.get("ok"):
            status = "Disponible"
        elif res.get("ip"):
            status = "Partiel (danael.fun bloqué)"
        else:
            status = "Inaccessible"
        updated = storage.update_proxy(
            entry["id"],
            status=status,
            last_public_ip=res.get("ip", ""),
            latency_ms=res.get("latency_ms"),
            danael_reachable=bool(res.get("danael_reachable")),
            error=res.get("error", ""),
            last_tested_at=time.time(),
        )
        return updated or entry

    tested = await asyncio.gather(*(probe_one(p) for p in pool))
    ok_count = sum(1 for p in tested if p.get("danael_reachable"))
    await bot_runner.emit_log("INFO", f"Test pool terminé : {ok_count}/{len(tested)} proxy(s) opérationnel(s) sur danael.fun.")
    return {"ok": True, "operational": ok_count, "proxies": tested}


@app.delete("/api/proxies")
async def clear_proxies_pool() -> Dict[str, Any]:
    storage.clear_proxies()
    await bot_runner.emit_log("INFO", "Pool de proxies vidé.")
    return {"ok": True}


@app.delete("/api/proxies/{proxy_id}")
async def remove_proxy_entry(proxy_id: int) -> Dict[str, Any]:
    if not storage.delete_proxy(proxy_id):
        raise HTTPException(status_code=404, detail="Proxy introuvable.")
    return {"ok": True}


@app.post("/api/proxies/discover")
async def discover_public_proxies(req: Optional[ProxyDiscoverRequest] = None) -> Dict[str, Any]:
    r = req or ProxyDiscoverRequest()
    started = auto_harvester.start_discovery(
        target_alive=r.target_alive,
        max_candidates=r.max_candidates,
        replace_dead=r.replace_dead,
    )
    if not started:
        raise HTTPException(status_code=409, detail="Une recherche de proxys publics est déjà en cours.")
    return {"ok": True, "discovering": True, "status_text": auto_harvester.status_text}


@app.post("/api/proxies/discover/stop")
async def stop_discover_public_proxies() -> Dict[str, Any]:
    stopped = await auto_harvester.stop_discovery()
    return {"ok": True, "stopped": stopped}


@app.post("/api/proxies/auto-refresh")
async def set_auto_refresh(req: AutoRefreshConfigRequest) -> Dict[str, Any]:
    cfg = storage.update_auto_pool_config(
        enabled=req.enabled,
        interval_seconds=max(60, req.interval_seconds),
        target_alive=max(1, min(25, req.target_alive)),
        max_candidates=max(60, min(900, req.max_candidates)),
    )
    auto_harvester.ensure_refresh_loop()
    state_label = f"activé ({cfg['interval_seconds']}s)" if cfg["enabled"] else "désactivé"
    await bot_runner.emit_log("INFO", f"[Auto-Pool] Rafraîchissement automatique {state_label}.")
    return {"ok": True, "config": cfg}


@app.get("/api/sessions")
async def list_sessions() -> List[Dict[str, Any]]:
    return storage.list_sessions()


@app.post("/api/sessions")
async def create_session(req: CreateSessionRequest) -> Dict[str, Any]:
    session = storage.create_session(
        name=req.name,
        method_type=req.method_type,
        proxy_url=req.proxy_url,
        local_address=req.local_address,
        rotation_url=req.rotation_url,
        user_agent=req.user_agent,
        notes=req.notes,
    )
    await bot_runner.emit_log("INFO", f"Session réseau isolée créée : {session['name']} ({session['method_type']})")
    return session


@app.post("/api/sessions/{session_id}/check-ip")
async def check_session_ip(session_id: int) -> Dict[str, Any]:
    session = storage.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session introuvable.")
    res = await probe_http_egress(
        proxy_url=session.get("proxy_url", ""),
        local_address=session.get("local_address", ""),
        samples=2,
    )
    if res.get("ip"):
        storage.update_session(
            session_id,
            last_public_ip=res["ip"],
            last_latency_ms=res.get("latency_ms"),
            ip_verified_at=time.time(),
            connection_state="Connecté" if res["ok"] else "Partiel",
        )
        await bot_runner.emit_log(
            "INFO",
            f"IP vérifiée pour {session['name']} : {res['ip']} ({res.get('latency_ms')} ms, stabilité {res.get('stability_pct')}%)",
        )
    else:
        storage.update_session(session_id, connection_state="Erreur")
        await bot_runner.emit_log("WARNING", f"Échec vérification IP pour {session['name']} : {res.get('error')}")
    return res


@app.get("/api/sessions/{session_id}/history")
async def get_session_history(session_id: int) -> List[Dict[str, Any]]:
    if not storage.get_session(session_id):
        raise HTTPException(status_code=404, detail="Session introuvable.")
    return storage.get_session_history(session_id)


@app.delete("/api/sessions/{session_id}")
async def delete_session(session_id: int) -> Dict[str, Any]:
    if not storage.delete_session(session_id):
        raise HTTPException(status_code=400, detail="Impossible de supprimer (dernière session ou introuvable).")
    return {"ok": True}


@app.post("/api/settings/supabase")
async def save_supabase_settings(req: SupabaseConfigRequest) -> Dict[str, Any]:
    cfg = storage.update_supabase_config(req.url, req.key, req.enabled)
    return {**cfg, "key": "***" if cfg.get("key") else ""}


@app.get("/api/accounts")
async def list_accounts() -> List[Dict[str, Any]]:
    return storage.list_accounts()


@app.post("/api/accounts")
async def create_account_record(req: SaveAccountRequest) -> Dict[str, Any]:
    acc = storage.save_account(req.model_dump())
    await storage.sync_account_to_supabase(acc)
    await bot_runner.emit_log("INFO", f"Compte enregistré via API : {acc['full_username']} @ {acc['server_address']}")
    return acc


@app.delete("/api/accounts/{account_id}")
async def delete_account(account_id: int) -> Dict[str, Any]:
    if not storage.delete_account(account_id):
        raise HTTPException(status_code=404, detail="Compte introuvable.")
    return {"ok": True}


@app.get("/api/accounts/export")
async def export_accounts(format: str = Query(default="json", pattern="^(json|csv|txt)$")) -> Response:
    accounts = storage.list_accounts(limit=500)
    if format == "json":
        return JSONResponse(
            content=accounts,
            headers={"Content-Disposition": 'attachment; filename="danael_accounts.json"'},
        )
    if format == "csv":
        output = io.StringIO()
        fields = [
            "id", "session_name", "method_type", "full_username", "password", "uuid", "server_name",
            "server_city", "server_address", "port", "protocol", "expires_at",
            "public_ip_used", "ssh_payload", "vmess_ws_uri", "vmess_wss_uri",
            "vless_ws_uri", "vless_wss_uri", "created_at",
        ]
        writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for acc in accounts:
            writer.writerow(acc)
        return Response(
            content=output.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="danael_accounts.csv"'},
        )

    lines: List[str] = []
    for acc in accounts:
        lines.append(f"=== {acc['full_username']} ({acc['server_name']} - {acc['server_city']}) ===")
        lines.append(f"Session     : {acc.get('session_name', '')} ({acc.get('method_type', '')})")
        lines.append(f"Login       : {acc['full_username']}")
        lines.append(f"Mot de passe: {acc['password']}")
        if acc.get("uuid"):
            lines.append(f"UUID V2Ray  : {acc['uuid']}")
        lines.append(f"Serveur     : {acc['server_address']}")
        lines.append(f"Ports       : {acc['port']}")
        lines.append(f"Protocole   : {acc['protocol']}")
        lines.append(f"Expiration  : {acc['expires_at']}")
        lines.append(f"IP Session  : {acc['public_ip_used'] or 'n/d'}")
        if acc.get("ssh_payload"):
            lines.append(f"SSH Payload : {acc['ssh_payload']}")
        if acc.get("vless_ws_uri"):
            lines.append(f"VLESS WS 80 : {acc['vless_ws_uri']}")
        if acc.get("vless_wss_uri"):
            lines.append(f"VLESS WSS443: {acc['vless_wss_uri']}")
        if acc.get("vmess_ws_uri"):
            lines.append(f"VMESS WS 80 : {acc['vmess_ws_uri']}")
        if acc.get("vmess_wss_uri"):
            lines.append(f"VMESS WSS443: {acc['vmess_wss_uri']}")
        lines.append("")
    return PlainTextResponse(
        content="\n".join(lines) if lines else "Aucun compte enregistré.",
        headers={"Content-Disposition": 'attachment; filename="danael_accounts.txt"'},
    )


@app.websocket("/ws/logs")
async def websocket_logs(ws: WebSocket) -> None:
    await ws_manager.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)
    except Exception:
        ws_manager.disconnect(ws)

import asyncio
import csv
import io
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import List

import httpx
import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel

from .ip_intel import classify_ip_locally, record_traffic_and_ip, resolve_geoip, upsert_ip_profile
from .ml.classifier import classifier
from .ml.dataset import append_sample, load_dataset
from .state import ROOT_DIR, config, init_databases
from .target_app import (
    clear_ip_rate_limits,
    get_defense_telemetry,
    reload_trusted_ips,
    set_ws_notifier,
    target_app,
    uncache_blocked_ip,
)

app = FastAPI(title="Sovren Attack Detector API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class WSManager:
    def __init__(self) -> None:
        self.clients: List[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.clients.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.clients:
            self.clients.remove(ws)

    async def broadcast(self) -> None:
        stale = []
        for ws in self.clients:
            try:
                await ws.send_json({"type": "refresh"})
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect(ws)


ws_mgr = WSManager()
set_ws_notifier(ws_mgr.broadcast)


@app.on_event("startup")
async def on_startup() -> None:
    init_databases()
    # Backfill ip_profiles from existing traffic_logs if ip_profiles is empty
    with sqlite3.connect(config.DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        has_profiles = conn.execute("SELECT COUNT(*) FROM ip_profiles").fetchone()[0]
        if has_profiles == 0:
            old_logs = conn.execute("SELECT * FROM traffic_logs ORDER BY id ASC").fetchall()
            for r in old_logs:
                upsert_ip_profile(
                    ip=r["source_ip"],
                    protocol=r["protocol"] if "protocol" in r.keys() else "HTTP/TCP",
                    dst_port=r["dst_port"] if "dst_port" in r.keys() else config.TARGET_PORT,
                    user_agent=r["user_agent"] if "user_agent" in r.keys() else "",
                    path=r["path"],
                    attack_label=r["predicted_attack"],
                    action_taken=r["action_taken"],
                    geo=classify_ip_locally(r["source_ip"]),
                    ts=r["created_at"],
                )
    classifier.load_or_train()
    # Start Target Vulnerable Web App (:9000) inside the same process
    t_cfg = uvicorn.Config(
        target_app,
        host="0.0.0.0",
        port=config.TARGET_PORT,
        log_level="warning",
        backlog=4096,
        timeout_keep_alive=30,
    )
    server = uvicorn.Server(t_cfg)
    asyncio.create_task(server.serve())


class LoginBody(BaseModel):
    username: str
    password: str


@app.post("/api/auth/login")
def auth_login(body: LoginBody):
    load_dotenv(ROOT_DIR / ".env", override=True)
    u = os.getenv("SOVREN_ADMIN_USER", config.ADMIN_USER).strip()
    p = os.getenv("SOVREN_ADMIN_PASSWORD", config.ADMIN_PASSWORD).strip()
    if body.username.strip() != u or body.password.strip() != p:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return {"token": secrets.token_urlsafe(24), "username": u}


@app.get("/api/overview")
def get_overview():
    with sqlite3.connect(config.DB_PATH, timeout=15.0) as conn:
        conn.row_factory = sqlite3.Row
        total = conn.execute("SELECT COUNT(*) FROM traffic_logs").fetchone()[0]
        attacks = conn.execute(
            "SELECT COUNT(*) FROM traffic_logs WHERE predicted_attack != 'NORMAL'"
        ).fetchone()[0]
        blocked_req = conn.execute(
            "SELECT COUNT(*) FROM traffic_logs WHERE action_taken = 'BLOCKED'"
        ).fetchone()[0]
        blocked_ips = conn.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0]
        logs = [
            dict(r)
            for r in conn.execute("SELECT * FROM traffic_logs ORDER BY id DESC LIMIT 40").fetchall()
        ]
        by_type = [
            dict(r)
            for r in conn.execute(
                "SELECT predicted_attack as name, COUNT(*) as count FROM traffic_logs GROUP BY predicted_attack"
            ).fetchall()
        ]
    return {
        "shield_active": config.SHIELD_ACTIVE,
        "mode": config.MODE,
        "ai_ready": bool(config.GEMINI_API_KEY),
        "target_url": f"http://127.0.0.1:{config.TARGET_PORT}",
        "cards": {
            "total_requests": total,
            "detected_attacks": attacks,
            "blocked_requests": blocked_req,
            "blocked_ips": blocked_ips,
        },
        "by_type": by_type,
        "logs": logs,
    }


@app.post("/api/shield/toggle")
async def toggle_shield():
    config.SHIELD_ACTIVE = not config.SHIELD_ACTIVE
    await ws_mgr.broadcast()
    return {"shield_active": config.SHIELD_ACTIVE}


@app.get("/api/shield/blocked")
def get_blocked():
    with sqlite3.connect(config.DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = [dict(r) for r in conn.execute("SELECT * FROM blocked_ips ORDER BY blocked_at DESC").fetchall()]
    return {"blocked_ips": rows, "shield_active": config.SHIELD_ACTIVE}


@app.delete("/api/shield/blocked/{ip}")
async def unblock_ip(ip: str):
    with sqlite3.connect(config.DB_PATH) as conn:
        conn.execute("DELETE FROM blocked_ips WHERE ip_address = ?", (ip,))
        conn.commit()
    clear_ip_rate_limits(ip)
    await ws_mgr.broadcast()
    return {"unblocked": ip}


class ModeBody(BaseModel):
    mode: str


@app.post("/api/settings/mode")
async def set_mode(body: ModeBody):
    if body.mode not in ("ml", "ai"):
        raise HTTPException(status_code=400, detail="Mode must be 'ml' or 'ai'")
    # STRICT GATE: AI mode cannot be activated without a real Gemini API key
    if body.mode == "ai" and not config.GEMINI_API_KEY.strip():
        raise HTTPException(
            status_code=400,
            detail="GEMINI_API_KEY is required to activate AI Mode. Add your key in Settings first.",
        )
    config.MODE = body.mode
    await ws_mgr.broadcast()
    return {"mode": config.MODE}


class GeminiKeyBody(BaseModel):
    api_key: str
    model: str = "gemini-2.5-flash"


@app.post("/api/settings/gemini")
async def save_gemini_key(body: GeminiKeyBody):
    key = body.api_key.strip()
    if not key:
        config.GEMINI_API_KEY = ""
        if config.MODE == "ai":
            config.MODE = "ml"
        return {"configured": False, "detail": "API key cleared; switched to ML Mode."}

    # Verify the key against Gemini API before accepting it
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{body.model}?key={key}"
    try:
        async with httpx.AsyncClient(timeout=6.0) as client:
            r = await client.get(url)
        if r.status_code != 200:
            raise HTTPException(status_code=401, detail=f"Gemini API rejected key (HTTP {r.status_code})")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Could not reach Gemini API: {exc}")

    config.GEMINI_API_KEY = key
    config.GEMINI_MODEL = body.model
    return {"configured": True, "model": config.GEMINI_MODEL}


@app.get("/api/ml/info")
def ml_info():
    rows = load_dataset()
    return {
        "model": classifier.metadata(),
        "sample_preview": [{"payload": p, "label": l} for p, l in rows[-15:]],
    }


@app.post("/api/ml/train")
def ml_train():
    return {"model": classifier.train()}


class SampleBody(BaseModel):
    payload: str
    label: str


@app.post("/api/ml/sample")
def ml_add_sample(body: SampleBody):
    append_sample(body.payload, body.label)
    return {"model": classifier.train()}


class CsvUploadBody(BaseModel):
    csv_text: str


@app.post("/api/ml/import-csv")
def ml_import_csv(body: CsvUploadBody):
    added = classifier.import_csv_text(body.csv_text)
    return {"added": added, "model": classifier.train()}


class PredictBody(BaseModel):
    payload: str


@app.post("/api/ml/predict")
def ml_predict(body: PredictBody):
    label, conf, probs, source = classifier.predict_with_source(body.payload)
    return {"label": label, "confidence": conf, "probabilities": probs, "source": source}


class LabAttackBody(BaseModel):
    attack_type: str
    attacker_ip: str = "10.10.10.55"
    custom_payload: str = ""


@app.post("/api/lab/run-attack")
async def run_lab_attack(body: LabAttackBody):
    """Fires real HTTP requests against the Target App (:9000) to demonstrate Shield OFF vs ON."""
    base = f"http://127.0.0.1:{config.TARGET_PORT}"
    headers = {"X-Attacker-IP": body.attacker_ip}
    results = []

    async with httpx.AsyncClient(timeout=5.0) as client:
        if body.attack_type == "NORMAL":
            r = await client.get(f"{base}/search", params={"q": body.custom_payload or "laptop"}, headers=headers)
            results.append({"status": r.status_code, "response": r.json()})
        elif body.attack_type == "SQL_INJECTION":
            q = body.custom_payload or "' OR '1'='1"
            r = await client.get(f"{base}/search", params={"q": q}, headers=headers)
            results.append({"status": r.status_code, "response": r.json()})
        elif body.attack_type == "PATH_TRAVERSAL":
            p = body.custom_payload or "../../etc/passwd"
            r = await client.get(f"{base}/files", params={"name": p}, headers=headers)
            results.append({"status": r.status_code, "response": r.json()})
        elif body.attack_type == "BRUTE_FORCE":
            for pw in ["123456", "password", "admin123", "qwerty", "toor"]:
                r = await client.post(
                    f"{base}/login",
                    json={"username": "admin", "password": pw},
                    headers=headers,
                )
                results.append({"password_tried": pw, "status": r.status_code, "response": r.json()})
                if r.status_code == 403:
                    break
        elif body.attack_type == "XSS":
            q = body.custom_payload or "<script>alert(1)</script>"
            r = await client.get(f"{base}/search", params={"q": q}, headers=headers)
            results.append({"status": r.status_code, "response": r.json()})
        elif body.attack_type == "COMMAND_INJECTION":
            q = body.custom_payload or "test;whoami"
            r = await client.get(f"{base}/search", params={"q": q}, headers=headers)
            results.append({"status": r.status_code, "response": r.json()})
        elif body.attack_type == "CUSTOM":
            q = body.custom_payload or "laptop"
            r = await client.get(f"{base}/search", params={"q": q}, headers=headers)
            results.append({"status": r.status_code, "response": r.json()})
        else:
            raise HTTPException(status_code=400, detail="Unknown attack_type")

    return {"shield_active": config.SHIELD_ACTIVE, "results": results}


@app.get("/api/reports/csv")
def export_report_csv():
    with sqlite3.connect(config.DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM traffic_logs ORDER BY id DESC").fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    headers = ["id", "created_at", "source_ip", "method", "path", "predicted_attack", "confidence", "detector_source", "action_taken", "status_code", "payload"]
    w.writerow(headers)
    for r in rows:
        w.writerow([r[h] for h in headers])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sovren_detection_report.csv"'},
    )


@app.get("/api/reports/pdf")
def export_report_pdf():
    with sqlite3.connect(config.DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM traffic_logs ORDER BY id DESC LIMIT 30").fetchall()
    lines = ["SOVREN ATTACK DETECTOR - DETECTION & SHIELD REPORT", "=" * 60, ""]
    if not rows:
        lines.append("No traffic events recorded yet.")
    else:
        for r in rows:
            lines.append(
                f"#{r['id']} [{r['created_at'][11:19]}] {r['source_ip']} | {r['predicted_attack']} ({int(r['confidence']*100)}%) | {r['action_taken']} (HTTP {r['status_code']})"
            )
            lines.append(f"  Engine: {r['detector_source']} | Payload: {r['payload'][:75]}")
    escaped = [ln.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")[:95] for ln in lines[:45]]
    ops = ["BT", "/F1 9 Tf", "36 760 Td", "13 TL"] + [
        f"({ln}) Tj" if i == 0 else f"T* ({ln}) Tj" for i, ln in enumerate(escaped)
    ] + ["ET"]
    stream = "\n".join(ops).encode("latin-1", errors="replace")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream)} >> stream\n".encode("ascii") + stream + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offs = [0]
    for o in objs:
        offs.append(len(out))
        out.extend(o)
    xp = len(out)
    out.extend(f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offs[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(f"trailer << /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xp}\n%%EOF\n".encode("ascii"))
    return Response(
        content=bytes(out),
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="sovren_detection_report.pdf"'},
    )


@app.get("/api/ip-collector")
def get_ip_collector():
    with sqlite3.connect(config.DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        profiles = [
            dict(r)
            for r in conn.execute("SELECT * FROM ip_profiles ORDER BY last_seen DESC LIMIT 100").fetchall()
        ]
        blocked_set = {
            r[0] for r in conn.execute("SELECT ip_address FROM blocked_ips").fetchall()
        }
        for p in profiles:
            p["is_blocked"] = p["ip_address"] in blocked_set

        packets = [
            dict(r)
            for r in conn.execute(
                "SELECT id, source_ip, method, path, payload, predicted_attack, action_taken, status_code, created_at, protocol, src_port, dst_port, user_agent, geo_country, geo_city, isp, latency_ms FROM traffic_logs ORDER BY id DESC LIMIT 60"
            ).fetchall()
        ]
        proto_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT protocol as name, COUNT(*) as count FROM traffic_logs GROUP BY protocol ORDER BY count DESC"
            ).fetchall()
        ]

    unique_ips = len(profiles)
    public_ips = sum(1 for p in profiles if p.get("asn") not in ("LOOPBACK", "RFC1918", "PRIVATE", "UNKNOWN"))
    private_ips = unique_ips - public_ips
    high_risk_ips = sum(1 for p in profiles if (p.get("risk_score") or 0) >= 50)
    tcp_count = sum(r["count"] for r in proto_rows if "TCP" in (r["name"] or "").upper() or "HTTP" in (r["name"] or "").upper())
    udp_count = sum(r["count"] for r in proto_rows if "UDP" in (r["name"] or "").upper())

    return {
        "summary": {
            "unique_ips": unique_ips,
            "public_ips": public_ips,
            "private_ips": private_ips,
            "high_risk_ips": high_risk_ips,
            "tcp_count": tcp_count,
            "udp_count": udp_count,
        },
        "profiles": profiles,
        "protocol_breakdown": proto_rows,
        "recent_packets": packets,
    }


class IpLookupBody(BaseModel):
    ip_address: str


@app.post("/api/ip-collector/lookup")
async def lookup_ip(body: IpLookupBody):
    ip = body.ip_address.strip()
    if not ip:
        raise HTTPException(status_code=400, detail="IP address is required")
    geo = await resolve_geoip(ip)
    return {"ip_address": ip, "geo": geo}


class PacketProbeBody(BaseModel):
    source_ip: str = "45.33.32.156"
    protocol: str = "UDP"
    src_port: int = 51820
    dst_port: int = 53
    payload: str = "DNS/UDP telemetry probe"


@app.post("/api/ip-collector/probe")
async def probe_packet(body: PacketProbeBody):
    ip = body.source_ip.strip() or "10.10.10.99"
    proto = body.protocol.strip().upper() or "TCP"
    geo = await resolve_geoip(ip)
    label, conf, _ = classifier.predict(body.payload)
    action = "BLOCKED" if (config.SHIELD_ACTIVE and label != "NORMAL") else (
        "DETECTED_UNBLOCKED" if label != "NORMAL" else "ALLOWED"
    )
    code = 403 if action == "BLOCKED" else 200
    record_traffic_and_ip(
        ip=ip,
        method=proto,
        path=f"/{proto.lower()}:{body.dst_port}",
        payload=body.payload,
        label=label,
        conf=conf,
        source="packet_collector",
        action=action,
        code=code,
        protocol=proto,
        src_port=body.src_port,
        dst_port=body.dst_port,
        user_agent=f"Sovren-Probe/{proto}",
        geo=geo,
        latency_ms=1.2,
    )
    await ws_mgr.broadcast()
    return {"recorded": True, "ip": ip, "protocol": proto, "geo": geo, "label": label, "action": action}


class RuntimeSettingsBody(BaseModel):
    auto_block_enabled: bool
    brute_force_threshold: int
    brute_force_window_sec: float
    password_lockout_seconds: float = 60.0
    ddos_rate_limit_enabled: bool = True
    ddos_max_requests: int = 25
    ddos_window_sec: float = 10.0
    geoip_enrichment_enabled: bool


class DefensePolicyBody(BaseModel):
    shield_active: bool | None = None
    emergency_lockdown: bool = False
    auto_block_enabled: bool = True
    protect_brute_force: bool = True
    brute_force_threshold: int = 4
    brute_force_window_sec: float = 15.0
    password_lockout_seconds: float = 60.0
    ddos_rate_limit_enabled: bool = True
    ddos_max_requests: int = 25
    ddos_window_sec: float = 10.0
    subnet_rate_limit_enabled: bool = True
    subnet_max_requests: int = 45
    global_ddos_enabled: bool = True
    global_max_requests: int = 80
    global_window_sec: float = 10.0
    surge_lockdown_seconds: float = 30.0
    max_concurrent_requests: int = 30
    protect_sqli: bool = True
    protect_path_traversal: bool = True
    protect_xss_cmdi: bool = True
    geoip_enrichment_enabled: bool = True


def _serialize_defense_policy() -> dict:
    return {
        "shield_active": config.SHIELD_ACTIVE,
        "emergency_lockdown": config.EMERGENCY_LOCKDOWN,
        "auto_block_enabled": config.AUTO_BLOCK_ENABLED,
        "protect_brute_force": config.PROTECT_BRUTE_FORCE,
        "brute_force_threshold": config.BRUTE_FORCE_THRESHOLD,
        "brute_force_window_sec": config.BRUTE_FORCE_WINDOW_SEC,
        "password_lockout_seconds": config.PASSWORD_LOCKOUT_SECONDS,
        "ddos_rate_limit_enabled": config.DDOS_RATE_LIMIT_ENABLED,
        "ddos_max_requests": config.DDOS_MAX_REQUESTS,
        "ddos_window_sec": config.DDOS_WINDOW_SEC,
        "subnet_rate_limit_enabled": config.SUBNET_RATE_LIMIT_ENABLED,
        "subnet_max_requests": config.SUBNET_MAX_REQUESTS,
        "global_ddos_enabled": config.GLOBAL_DDOS_ENABLED,
        "global_max_requests": config.GLOBAL_MAX_REQUESTS,
        "global_window_sec": config.GLOBAL_WINDOW_SEC,
        "surge_lockdown_seconds": config.SURGE_LOCKDOWN_SECONDS,
        "max_concurrent_requests": config.MAX_CONCURRENT_REQUESTS,
        "protect_sqli": config.PROTECT_SQLI,
        "protect_path_traversal": config.PROTECT_PATH_TRAVERSAL,
        "protect_xss_cmdi": config.PROTECT_XSS_CMDI,
        "geoip_enrichment_enabled": config.GEOIP_ENRICHMENT_ENABLED,
    }


@app.get("/api/defense/status")
def get_defense_status():
    with sqlite3.connect(config.DB_PATH, timeout=15.0) as conn:
        conn.row_factory = sqlite3.Row
        trusted = [
            dict(r)
            for r in conn.execute("SELECT * FROM trusted_ips ORDER BY added_at DESC").fetchall()
        ]
        blocked_count = conn.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0]
    return {
        "policy": _serialize_defense_policy(),
        "telemetry": get_defense_telemetry(),
        "trusted_ips": trusted,
        "blocked_ips_count": blocked_count,
    }


@app.post("/api/defense/policy")
async def update_defense_policy(body: DefensePolicyBody):
    if body.shield_active is not None:
        config.SHIELD_ACTIVE = body.shield_active
    config.EMERGENCY_LOCKDOWN = body.emergency_lockdown
    config.AUTO_BLOCK_ENABLED = body.auto_block_enabled
    config.PROTECT_BRUTE_FORCE = body.protect_brute_force
    config.BRUTE_FORCE_THRESHOLD = max(2, min(50, body.brute_force_threshold))
    config.BRUTE_FORCE_WINDOW_SEC = max(5.0, min(120.0, body.brute_force_window_sec))
    config.PASSWORD_LOCKOUT_SECONDS = max(10.0, min(600.0, body.password_lockout_seconds))
    config.DDOS_RATE_LIMIT_ENABLED = body.ddos_rate_limit_enabled
    config.DDOS_MAX_REQUESTS = max(5, min(5000, body.ddos_max_requests))
    config.DDOS_WINDOW_SEC = max(1.0, min(120.0, body.ddos_window_sec))
    config.SUBNET_RATE_LIMIT_ENABLED = body.subnet_rate_limit_enabled
    config.SUBNET_MAX_REQUESTS = max(10, min(5000, body.subnet_max_requests))
    config.GLOBAL_DDOS_ENABLED = body.global_ddos_enabled
    config.GLOBAL_MAX_REQUESTS = max(15, min(10000, body.global_max_requests))
    config.GLOBAL_WINDOW_SEC = max(1.0, min(120.0, body.global_window_sec))
    config.SURGE_LOCKDOWN_SECONDS = max(5.0, min(600.0, body.surge_lockdown_seconds))
    config.MAX_CONCURRENT_REQUESTS = max(5, min(2000, body.max_concurrent_requests))
    config.PROTECT_SQLI = body.protect_sqli
    config.PROTECT_PATH_TRAVERSAL = body.protect_path_traversal
    config.PROTECT_XSS_CMDI = body.protect_xss_cmdi
    config.GEOIP_ENRICHMENT_ENABLED = body.geoip_enrichment_enabled
    await ws_mgr.broadcast()
    return {"policy": _serialize_defense_policy(), "telemetry": get_defense_telemetry()}


@app.post("/api/defense/lockdown")
async def toggle_emergency_lockdown():
    config.EMERGENCY_LOCKDOWN = not config.EMERGENCY_LOCKDOWN
    if config.EMERGENCY_LOCKDOWN:
        config.SHIELD_ACTIVE = True
    await ws_mgr.broadcast()
    return {"emergency_lockdown": config.EMERGENCY_LOCKDOWN, "shield_active": config.SHIELD_ACTIVE}


class ResetFloodBody(BaseModel):
    clear_blocked: bool = False


@app.post("/api/defense/reset-flood")
async def reset_flood_state(body: ResetFloodBody):
    config.EMERGENCY_LOCKDOWN = False
    if body.clear_blocked:
        with sqlite3.connect(config.DB_PATH, timeout=15.0) as conn:
            conn.execute("DELETE FROM blocked_ips")
            conn.commit()
        uncache_blocked_ip(None)
    clear_ip_rate_limits()
    await ws_mgr.broadcast()
    return {"reset": True, "telemetry": get_defense_telemetry()}


class TrustedIpBody(BaseModel):
    ip_address: str
    note: str = "Operator Allowlist"


@app.post("/api/defense/trusted")
async def add_trusted_ip(body: TrustedIpBody):
    ip = body.ip_address.strip()
    if not ip:
        raise HTTPException(status_code=400, detail="IP address is required")
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with sqlite3.connect(config.DB_PATH, timeout=15.0) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO trusted_ips (ip_address, note, added_at) VALUES (?, ?, ?)",
            (ip, body.note.strip() or "Trusted Host", ts),
        )
        conn.execute("DELETE FROM blocked_ips WHERE ip_address = ?", (ip,))
        conn.commit()
    uncache_blocked_ip(ip)
    clear_ip_rate_limits(ip)
    reload_trusted_ips()
    await ws_mgr.broadcast()
    return {"added": ip}


@app.delete("/api/defense/trusted/{ip}")
async def remove_trusted_ip(ip: str):
    with sqlite3.connect(config.DB_PATH, timeout=15.0) as conn:
        conn.execute("DELETE FROM trusted_ips WHERE ip_address = ?", (ip,))
        conn.commit()
    reload_trusted_ips()
    await ws_mgr.broadcast()
    return {"removed": ip}


@app.get("/api/settings/runtime")
def get_runtime_settings():
    return {
        "auto_block_enabled": config.AUTO_BLOCK_ENABLED,
        "brute_force_threshold": config.BRUTE_FORCE_THRESHOLD,
        "brute_force_window_sec": config.BRUTE_FORCE_WINDOW_SEC,
        "password_lockout_seconds": config.PASSWORD_LOCKOUT_SECONDS,
        "ddos_rate_limit_enabled": config.DDOS_RATE_LIMIT_ENABLED,
        "ddos_max_requests": config.DDOS_MAX_REQUESTS,
        "ddos_window_sec": config.DDOS_WINDOW_SEC,
        "geoip_enrichment_enabled": config.GEOIP_ENRICHMENT_ENABLED,
    }


@app.post("/api/settings/runtime")
async def update_runtime_settings(body: RuntimeSettingsBody):
    config.AUTO_BLOCK_ENABLED = body.auto_block_enabled
    config.BRUTE_FORCE_THRESHOLD = max(2, min(50, body.brute_force_threshold))
    config.BRUTE_FORCE_WINDOW_SEC = max(5.0, min(120.0, body.brute_force_window_sec))
    config.PASSWORD_LOCKOUT_SECONDS = max(10.0, min(600.0, body.password_lockout_seconds))
    config.DDOS_RATE_LIMIT_ENABLED = body.ddos_rate_limit_enabled
    config.DDOS_MAX_REQUESTS = max(5, min(5000, body.ddos_max_requests))
    config.DDOS_WINDOW_SEC = max(1.0, min(120.0, body.ddos_window_sec))
    config.GEOIP_ENRICHMENT_ENABLED = body.geoip_enrichment_enabled
    await ws_mgr.broadcast()
    return get_runtime_settings()


@app.post("/api/settings/clear-logs")
async def clear_traffic_logs():
    with sqlite3.connect(config.DB_PATH) as conn:
        conn.execute("DELETE FROM traffic_logs")
        conn.execute("DELETE FROM ip_profiles")
        conn.commit()
    clear_ip_rate_limits()
    await ws_mgr.broadcast()
    return {"cleared": True}


@app.post("/api/settings/clear-blocked")
async def clear_blocked_ips():
    with sqlite3.connect(config.DB_PATH) as conn:
        conn.execute("DELETE FROM blocked_ips")
        conn.commit()
    clear_ip_rate_limits()
    await ws_mgr.broadcast()
    return {"cleared": True}


@app.websocket("/ws/live")
async def ws_live(ws: WebSocket):
    await ws_mgr.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_mgr.disconnect(ws)

import hashlib
import html
import ipaddress
import json
import sqlite3
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from email.parser import BytesParser
from email.policy import default as email_policy
from typing import Deque, Dict, List, Set

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pathlib import Path
from urllib.parse import parse_qs

from .ip_intel import record_traffic_and_ip, resolve_geoip_fast
from .ml.classifier import classifier
from .state import config

target_app = FastAPI(title="TargetShop Vulnerable Demo App", version="1.0.0")

# In-memory defense state & O(1) caches for high-concurrency flood protection
_login_burst: Dict[str, List[float]] = defaultdict(list)
_ip_request_times: Dict[str, Deque[float]] = defaultdict(deque)
_subnet_request_times: Dict[str, Deque[float]] = defaultdict(deque)
_global_request_times: Deque[float] = deque()
_password_lockout_until: Dict[str, float] = {}
_global_surge_until: float = 0.0
_in_flight_requests: int = 0

_blocked_ips_cache: Set[str] = set()
_blocked_cache_loaded: bool = False
_trusted_ips_cache: Set[str] = set()
_trusted_cache_loaded: bool = False

_defense_stats: Dict[str, float | int] = {
    "dropped_flood_total": 0,
    "dropped_per_ip": 0,
    "dropped_subnet": 0,
    "dropped_global_surge": 0,
    "dropped_concurrency": 0,
    "dropped_lockout": 0,
    "peak_concurrent": 0,
    "peak_window_hits": 0,
    "last_flood_log_ts": 0.0,
    "last_normal_log_ts": 0.0,
    "last_ws_broadcast_ts": 0.0,
}


def _ensure_caches_loaded() -> None:
    global _blocked_cache_loaded, _trusted_cache_loaded
    if not _blocked_cache_loaded:
        try:
            with sqlite3.connect(config.DB_PATH, timeout=10.0) as conn:
                rows = conn.execute("SELECT ip_address FROM blocked_ips").fetchall()
                _blocked_ips_cache.clear()
                _blocked_ips_cache.update(r[0] for r in rows)
            _blocked_cache_loaded = True
        except Exception:
            pass
    if not _trusted_cache_loaded:
        try:
            with sqlite3.connect(config.DB_PATH, timeout=10.0) as conn:
                rows = conn.execute("SELECT ip_address FROM trusted_ips").fetchall()
                _trusted_ips_cache.clear()
                _trusted_ips_cache.update(r[0] for r in rows)
            _trusted_cache_loaded = True
        except Exception:
            pass


def reload_trusted_ips() -> None:
    global _trusted_cache_loaded
    _trusted_cache_loaded = False
    _ensure_caches_loaded()


def uncache_blocked_ip(ip: str | None = None) -> None:
    if ip:
        _blocked_ips_cache.discard(ip)
    else:
        _blocked_ips_cache.clear()


def clear_ip_rate_limits(ip: str | None = None) -> None:
    """Clear in-memory rate-limit, burst, surge, and password-lockout state."""
    global _global_surge_until
    if ip:
        _login_burst.pop(ip, None)
        _ip_request_times.pop(ip, None)
        _password_lockout_until.pop(ip, None)
        _blocked_ips_cache.discard(ip)
    else:
        _login_burst.clear()
        _ip_request_times.clear()
        _subnet_request_times.clear()
        _global_request_times.clear()
        _password_lockout_until.clear()
        _global_surge_until = 0.0
        _blocked_ips_cache.clear()
        for k in (
            "dropped_flood_total",
            "dropped_per_ip",
            "dropped_subnet",
            "dropped_global_surge",
            "dropped_concurrency",
            "dropped_lockout",
            "peak_concurrent",
            "peak_window_hits",
        ):
            _defense_stats[k] = 0


def get_defense_telemetry() -> dict:
    """Return live in-memory DDoS, concurrency, lockout, and cache metrics."""
    _ensure_caches_loaded()
    now = time.time()
    while _global_request_times and now - _global_request_times[0] >= config.GLOBAL_WINDOW_SEC:
        _global_request_times.popleft()
    active_lockouts = sum(1 for exp in _password_lockout_until.values() if exp > now)
    surge_rem = max(0.0, _global_surge_until - now)
    return {
        "in_flight_requests": _in_flight_requests,
        "global_window_hits": len(_global_request_times),
        "global_window_sec": config.GLOBAL_WINDOW_SEC,
        "surge_active": bool(config.EMERGENCY_LOCKDOWN or surge_rem > 0),
        "emergency_lockdown": config.EMERGENCY_LOCKDOWN,
        "surge_remaining_sec": round(surge_rem, 1),
        "active_lockouts": active_lockouts,
        "tracked_ips": len(_ip_request_times),
        "tracked_subnets": len(_subnet_request_times),
        "blocked_cache_count": len(_blocked_ips_cache),
        "trusted_ips": sorted(_trusted_ips_cache),
        "dropped_flood_total": int(_defense_stats["dropped_flood_total"]),
        "dropped_per_ip": int(_defense_stats["dropped_per_ip"]),
        "dropped_subnet": int(_defense_stats["dropped_subnet"]),
        "dropped_global_surge": int(_defense_stats["dropped_global_surge"]),
        "dropped_concurrency": int(_defense_stats["dropped_concurrency"]),
        "dropped_lockout": int(_defense_stats["dropped_lockout"]),
        "peak_concurrent": int(_defense_stats["peak_concurrent"]),
        "peak_window_hits": int(_defense_stats["peak_window_hits"]),
    }


def _extract_client_ip(request: Request) -> str:
    explicit = request.headers.get("X-Attacker-IP")
    if explicit:
        return explicit.strip()
    xff = request.headers.get("X-Forwarded-For")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


def _get_subnet(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip.strip())
        prefix = 24 if addr.version == 4 else 64
        return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))
    except ValueError:
        return ip


_DISALLOWED_UPLOAD_EXTS = {
    ".php", ".php3", ".php4", ".php5", ".phtml", ".phar",
    ".jsp", ".jspx", ".asp", ".aspx", ".sh", ".bash",
    ".bat", ".cmd", ".ps1", ".exe", ".cgi", ".pl",
}
_SAFE_DOCUMENT_EXTS = {".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".txt", ".csv"}


def _parse_upload_payload(content_type: str, body_bytes: bytes) -> dict | None:
    """Safely parse multipart/form-data or JSON upload payloads without external dependencies."""
    if not body_bytes:
        return None
    ct_lower = (content_type or "").lower()
    if "multipart/form-data" in ct_lower:
        raw_msg = (
            f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1", errors="ignore")
            + body_bytes
        )
        try:
            msg = BytesParser(policy=email_policy).parsebytes(raw_msg)
            if msg.is_multipart():
                for part in msg.iter_parts():
                    fn = part.get_filename()
                    if fn is not None:
                        data = part.get_payload(decode=True) or b""
                        return {
                            "filename": Path(fn).name or "unnamed.bin",
                            "content_type": part.get_content_type() or "application/octet-stream",
                            "data": data,
                        }
        except Exception:
            return None
    elif "application/json" in ct_lower:
        try:
            obj = json.loads(body_bytes.decode("utf-8", errors="ignore"))
            fn = Path(str(obj.get("filename") or "document.txt")).name
            part_ct = str(obj.get("content_type") or "text/plain")
            raw_text = str(obj.get("content") or "")
            return {
                "filename": fn,
                "content_type": part_ct,
                "data": raw_text.encode("utf-8", errors="ignore"),
            }
        except Exception:
            return None
    return None


def _build_upload_signature(upload_info: dict) -> str:
    """Build a safe inspection signature from upload metadata and printable header bytes."""
    fn = upload_info["filename"]
    part_ct = upload_info["content_type"]
    data: bytes = upload_info["data"]
    head_text = data[:4096].decode("utf-8", errors="ignore")
    # Only include printable text snippets if script/markup markers are present or file is plain text
    ext = Path(fn).suffix.lower()
    snippet = ""
    if ext not in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf"} or any(
        marker in head_text.lower() for marker in ("<?php", "<?=", "<script", "onerror=", "onload=", "javascript:")
    ):
        cleaned = " ".join(ch for ch in head_text[:400].split())
        snippet = f" {cleaned}"
    return f"POST /upload filename={fn} content_type={part_ct}{snippet}"


def _is_vector_protected(label: str) -> bool:
    if label == "NORMAL":
        return False
    if label == "SQL_INJECTION":
        return config.PROTECT_SQLI
    if label == "PATH_TRAVERSAL":
        return config.PROTECT_PATH_TRAVERSAL
    if label == "BRUTE_FORCE":
        return config.PROTECT_BRUTE_FORCE
    if label in ("XSS", "COMMAND_INJECTION", "OTHER_ATTACK"):
        return config.PROTECT_XSS_CMDI
    return True

# Callback injected by main.py to broadcast live WebSocket updates
_on_traffic_event = None


def set_ws_notifier(fn) -> None:
    global _on_traffic_event
    _on_traffic_event = fn


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _auto_block_ip(client_ip: str, reason: str, attack_type: str) -> None:
    """Insert or update a blocked IP record when auto-block is enabled."""
    if not config.AUTO_BLOCK_ENABLED or client_ip in _trusted_ips_cache:
        return
    if client_ip in _blocked_ips_cache:
        return
    _blocked_ips_cache.add(client_ip)
    ts = _now_iso()
    try:
        with sqlite3.connect(config.DB_PATH, timeout=15.0) as conn:
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute(
                "INSERT OR REPLACE INTO blocked_ips (ip_address, reason, attack_type, blocked_at) VALUES (?, ?, ?, ?)",
                (client_ip, reason, attack_type, ts),
            )
            conn.commit()
    except Exception:
        pass


def _is_ip_blocked(ip: str) -> bool:
    _ensure_caches_loaded()
    return ip in _blocked_ips_cache


async def _notify_ws_throttled(force: bool = False) -> None:
    if not _on_traffic_event:
        return
    now = time.time()
    if force or (now - float(_defense_stats["last_ws_broadcast_ts"])) >= 0.35:
        _defense_stats["last_ws_broadcast_ts"] = now
        await _on_traffic_event()


def _record_flood_drop_throttled(
    client_ip: str,
    method: str,
    path: str,
    sig: str,
    label: str,
    source: str,
    status_code: int,
    protocol: str,
    src_port: int,
    dst_port: int,
    user_agent: str,
    latency_ms: float,
) -> bool:
    """Record flood drops with rate-capped DB writes so SQLite stays responsive under 100+ concurrent reqs."""
    now = time.time()
    if (now - float(_defense_stats["last_flood_log_ts"])) < 0.25:
        return False
    _defense_stats["last_flood_log_ts"] = now
    try:
        geo = resolve_geoip_fast(client_ip, schedule_bg=False)
        record_traffic_and_ip(
            client_ip, method, path, sig,
            label, 0.99, source, "BLOCKED", status_code,
            protocol=protocol, src_port=src_port, dst_port=dst_port,
            user_agent=user_agent, geo=geo, latency_ms=latency_ms,
        )
    except Exception:
        pass
    return True


async def _analyze_with_gemini(payload_text: str) -> tuple[str, float] | None:
    if not config.GEMINI_API_KEY:
        return None
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{config.GEMINI_MODEL}:generateContent?key={config.GEMINI_API_KEY}"
    )
    prompt = (
        "Classify this HTTP request into one of: NORMAL, SQL_INJECTION, BRUTE_FORCE, PATH_TRAVERSAL, XSS, COMMAND_INJECTION, OTHER_ATTACK. "
        'Return strict JSON: {"label": "...", "confidence": 0.95}.\n'
        f"Request: {payload_text}"
    )
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            r = await client.post(
                url,
                json={
                    "contents": [{"parts": [{"text": prompt}]}],
                    "generationConfig": {"responseMimeType": "application/json"},
                },
            )
        if r.status_code == 200:
            txt = r.json()["candidates"][0]["content"]["parts"][0]["text"]
            parsed = json.loads(txt)
            lbl = str(parsed.get("label", "NORMAL")).upper()
            conf = float(parsed.get("confidence", 0.9))
            if lbl in ("NORMAL", "SQL_INJECTION", "BRUTE_FORCE", "PATH_TRAVERSAL", "XSS", "COMMAND_INJECTION", "OTHER_ATTACK"):
                return lbl, conf
    except Exception:
        return None
    return None


@target_app.middleware("http")
async def sovren_shield_middleware(request: Request, call_next):
    global _in_flight_requests, _global_surge_until
    t_start = time.perf_counter()
    now = time.time()
    _ensure_caches_loaded()

    _in_flight_requests += 1
    if _in_flight_requests > int(_defense_stats["peak_concurrent"]):
        _defense_stats["peak_concurrent"] = _in_flight_requests

    try:
        client_ip = _extract_client_ip(request)
        is_trusted = client_ip in _trusted_ips_cache
        src_port = int(
            request.headers.get("X-Source-Port")
            or (request.client.port if request.client and request.client.port else 0)
        )
        dst_port = int(request.headers.get("X-Target-Port") or config.TARGET_PORT)
        protocol = (request.headers.get("X-Protocol") or "HTTP/TCP").upper()
        user_agent = request.headers.get("user-agent", "")[:160]
        raw_query = str(request.url.query or "")
        fast_sig = f"{request.method} {request.url.path}" + (f"?{raw_query}" if raw_query else "")

        # ── FAST-PATH LAYER 1: Emergency Lockdown & Active Global Surge ──
        if config.SHIELD_ACTIVE and not is_trusted:
            if config.EMERGENCY_LOCKDOWN or (config.GLOBAL_DDOS_ENABLED and _global_surge_until > now):
                _defense_stats["dropped_flood_total"] += 1
                _defense_stats["dropped_global_surge"] += 1
                rem = max(1, int(_global_surge_until - now)) if _global_surge_until > now else 0
                reason = (
                    "Emergency Under-Attack Lockdown active"
                    if config.EMERGENCY_LOCKDOWN
                    else f"Global DDoS Surge Lockdown active ({rem}s remaining)"
                )
                latency_ms = (time.perf_counter() - t_start) * 1000.0
                if _record_flood_drop_throttled(
                    client_ip, request.method, request.url.path, fast_sig,
                    "DDOS_FLOOD", "global_surge_lockdown", 503,
                    protocol, src_port, dst_port, user_agent, latency_ms,
                ):
                    await _notify_ws_throttled()
                return JSONResponse(
                    status_code=503,
                    content={
                        "blocked": True,
                        "shield": "SOVREN SHIELD ACTIVE",
                        "detected_attack": "DDOS_FLOOD",
                        "reason": reason,
                        "attacker_ip": client_ip,
                    },
                )

            # ── FAST-PATH LAYER 2: O(1) In-Memory Blocklist Check ──
            if _is_ip_blocked(client_ip):
                _defense_stats["dropped_flood_total"] += 1
                latency_ms = (time.perf_counter() - t_start) * 1000.0
                if _record_flood_drop_throttled(
                    client_ip, request.method, request.url.path, fast_sig,
                    "BLOCKED_IP", "shield_blocklist", 403,
                    protocol, src_port, dst_port, user_agent, latency_ms,
                ):
                    await _notify_ws_throttled()
                return JSONResponse(
                    status_code=403,
                    content={"blocked": True, "reason": f"IP {client_ip} blocked by SOVREN SHIELD"},
                )

            # ── FAST-PATH LAYER 3: Max Concurrency Backpressure Cap ──
            if config.DDOS_RATE_LIMIT_ENABLED and _in_flight_requests > config.MAX_CONCURRENT_REQUESTS:
                _defense_stats["dropped_flood_total"] += 1
                _defense_stats["dropped_concurrency"] += 1
                reason = f"Concurrency cap exceeded ({_in_flight_requests}/{config.MAX_CONCURRENT_REQUESTS} in-flight)"
                latency_ms = (time.perf_counter() - t_start) * 1000.0
                if _record_flood_drop_throttled(
                    client_ip, request.method, request.url.path, fast_sig,
                    "DDOS_FLOOD", "concurrency_shedder", 503,
                    protocol, src_port, dst_port, user_agent, latency_ms,
                ):
                    await _notify_ws_throttled()
                return JSONResponse(
                    status_code=503,
                    content={
                        "blocked": True,
                        "shield": "SOVREN SHIELD ACTIVE",
                        "detected_attack": "DDOS_FLOOD",
                        "reason": reason,
                        "attacker_ip": client_ip,
                    },
                )

        # ── LAYER 4: Multi-Layer Sliding-Window Rate Tracking (Per-IP + Subnet + Global) ──
        ddos_reason = ""
        ddos_source = "ddos_rate_limiter"
        if config.DDOS_RATE_LIMIT_ENABLED and not is_trusted:
            # Bound tracked dict size under 5,000+ unique-IP multi-country floods
            if len(_ip_request_times) > 8000:
                _ip_request_times.clear()
            if len(_subnet_request_times) > 4000:
                _subnet_request_times.clear()

            # 4a. Per-IP window
            ip_dq = _ip_request_times[client_ip]
            while ip_dq and now - ip_dq[0] >= config.DDOS_WINDOW_SEC:
                ip_dq.popleft()
            ip_dq.append(now)
            if len(ip_dq) > config.DDOS_MAX_REQUESTS:
                ddos_reason = f"Per-IP rate limit exceeded ({len(ip_dq)} reqs / {config.DDOS_WINDOW_SEC}s)"
                ddos_source = "per_ip_rate_limiter"

            # 4b. /24 Subnet window (catches rotating IPs from the same subnet)
            if config.SUBNET_RATE_LIMIT_ENABLED:
                subnet = _get_subnet(client_ip)
                sub_dq = _subnet_request_times[subnet]
                while sub_dq and now - sub_dq[0] >= config.DDOS_WINDOW_SEC:
                    sub_dq.popleft()
                sub_dq.append(now)
                if not ddos_reason and len(sub_dq) > config.SUBNET_MAX_REQUESTS:
                    ddos_reason = f"Subnet {subnet} flood detected ({len(sub_dq)} reqs / {config.DDOS_WINDOW_SEC}s)"
                    ddos_source = "subnet_rate_limiter"

            # 4c. Global distributed flood window (catches multi-IP floods from anywhere)
            if config.GLOBAL_DDOS_ENABLED:
                while _global_request_times and now - _global_request_times[0] >= config.GLOBAL_WINDOW_SEC:
                    _global_request_times.popleft()
                _global_request_times.append(now)
                if len(_global_request_times) > int(_defense_stats["peak_window_hits"]):
                    _defense_stats["peak_window_hits"] = len(_global_request_times)
                if len(_global_request_times) > config.GLOBAL_MAX_REQUESTS:
                    if config.SHIELD_ACTIVE:
                        _global_surge_until = now + config.SURGE_LOCKDOWN_SECONDS
                    ddos_reason = (
                        f"Distributed global flood threshold exceeded "
                        f"({len(_global_request_times)} reqs / {config.GLOBAL_WINDOW_SEC}s)"
                    )
                    ddos_source = "global_surge_limiter"

        if ddos_reason and config.SHIELD_ACTIVE and not is_trusted:
            _defense_stats["dropped_flood_total"] += 1
            if ddos_source == "per_ip_rate_limiter":
                _defense_stats["dropped_per_ip"] += 1
                _auto_block_ip(client_ip, ddos_reason, "DDOS_FLOOD")
            elif ddos_source == "subnet_rate_limiter":
                _defense_stats["dropped_subnet"] += 1
                _auto_block_ip(client_ip, ddos_reason, "DDOS_FLOOD")
            else:
                _defense_stats["dropped_global_surge"] += 1
            latency_ms = (time.perf_counter() - t_start) * 1000.0
            if _record_flood_drop_throttled(
                client_ip, request.method, request.url.path, fast_sig,
                "DDOS_FLOOD", ddos_source, 429,
                protocol, src_port, dst_port, user_agent, latency_ms,
            ):
                await _notify_ws_throttled()
            return JSONResponse(
                status_code=429,
                content={
                    "blocked": True,
                    "shield": "SOVREN SHIELD ACTIVE",
                    "detected_attack": "DDOS_FLOOD",
                    "reason": ddos_reason,
                    "attacker_ip": client_ip,
                },
            )

        # ── LAYER 5: Full Request Body & Zero-Latency GeoIP Inspection ──
        geo = resolve_geoip_fast(client_ip, schedule_bg=(_in_flight_requests <= 8))
        body_bytes = await request.body()
        upload_info = None
        if request.url.path == "/upload" and request.method == "POST":
            upload_info = _parse_upload_payload(request.headers.get("content-type", ""), body_bytes)
            request.state.upload_info = upload_info

        body_str = "" if upload_info else body_bytes.decode("utf-8", errors="ignore")

        burst_tag = ""
        if config.PROTECT_BRUTE_FORCE and request.url.path in ("/login", "/admin") and request.method == "POST":
            _login_burst[client_ip] = [
                t for t in _login_burst[client_ip] if now - t < config.BRUTE_FORCE_WINDOW_SEC
            ]
            _login_burst[client_ip].append(now)
            if len(_login_burst[client_ip]) >= config.BRUTE_FORCE_THRESHOLD:
                burst_tag = f" [burst_attempt={len(_login_burst[client_ip])}]"
                if config.SHIELD_ACTIVE and not is_trusted:
                    _password_lockout_until[client_ip] = now + config.PASSWORD_LOCKOUT_SECONDS

        if upload_info:
            full_sig = _build_upload_signature(upload_info)
        else:
            full_sig = fast_sig
            if body_str:
                full_sig += f" {body_str}"
            full_sig += burst_tag

        # Enforce temporary password-attempt lockout on auth endpoints when Shield is ON
        lockout_exp = _password_lockout_until.get(client_ip, 0.0)
        if (
            config.SHIELD_ACTIVE
            and config.PROTECT_BRUTE_FORCE
            and not is_trusted
            and request.url.path in ("/login", "/admin")
            and lockout_exp > now
        ):
            _defense_stats["dropped_lockout"] += 1
            remaining = max(1, int(lockout_exp - now))
            latency_ms = (time.perf_counter() - t_start) * 1000.0
            try:
                record_traffic_and_ip(
                    client_ip, request.method, request.url.path, full_sig,
                    "BRUTE_FORCE", 0.99, "password_lockout", "BLOCKED", 429,
                    protocol=protocol, src_port=src_port, dst_port=dst_port,
                    user_agent=user_agent, geo=geo, latency_ms=latency_ms,
                )
            except Exception:
                pass
            await _notify_ws_throttled(force=True)
            return JSONResponse(
                status_code=429,
                content={
                    "blocked": True,
                    "shield": "SOVREN SHIELD ACTIVE",
                    "detected_attack": "BRUTE_FORCE",
                    "reason": f"Too many password attempts from {client_ip}. Try again in {remaining}s.",
                },
            )

        # Classify request using active mode
        detector_source = "ml_classifier"
        if ddos_reason:
            label, conf = "DDOS_FLOOD", 0.99
            detector_source = ddos_source
        elif config.MODE == "ai":
            ai_res = await _analyze_with_gemini(full_sig)
            if ai_res:
                label, conf = ai_res
                detector_source = f"gemini:{config.GEMINI_MODEL}"
            else:
                label, conf, _, detector_source = classifier.predict_with_source(full_sig)
                if detector_source == "ml_classifier":
                    detector_source = "ml_fallback"
        else:
            label, conf, _, detector_source = classifier.predict_with_source(full_sig)

        # Enforce ONLY when Shield is activated AND that specific vector is enabled
        if config.SHIELD_ACTIVE and not is_trusted and _is_vector_protected(label):
            _auto_block_ip(client_ip, f"Detected {label} ({round(conf*100)}%)", label)
            latency_ms = (time.perf_counter() - t_start) * 1000.0
            try:
                record_traffic_and_ip(
                    client_ip, request.method, request.url.path, full_sig,
                    label, conf, detector_source, "BLOCKED", 403,
                    protocol=protocol, src_port=src_port, dst_port=dst_port,
                    user_agent=user_agent, geo=geo, latency_ms=latency_ms,
                )
            except Exception:
                pass
            await _notify_ws_throttled(force=True)
            return JSONResponse(
                status_code=403,
                content={
                    "blocked": True,
                    "shield": "SOVREN SHIELD ACTIVE",
                    "detected_attack": label,
                    "confidence": conf,
                    "attacker_ip": client_ip,
                },
            )

        # Shield is OFF (or traffic is NORMAL / vector unchecked) -> forward to target app
        response = await call_next(request)
        action = "DETECTED_UNBLOCKED" if label != "NORMAL" else "ALLOWED"
        latency_ms = (time.perf_counter() - t_start) * 1000.0
        high_load = _in_flight_requests > 10 or len(_global_request_times) > 60
        is_flood_label = label == "DDOS_FLOOD"
        if is_flood_label:
            should_log = (now - float(_defense_stats["last_flood_log_ts"])) >= 0.25
            if should_log:
                _defense_stats["last_flood_log_ts"] = now
        else:
            should_log = (label != "NORMAL") or (not high_load) or ((now - float(_defense_stats["last_normal_log_ts"])) >= 0.15)
            if should_log and action == "ALLOWED" and high_load:
                _defense_stats["last_normal_log_ts"] = now
        if should_log:
            try:
                record_traffic_and_ip(
                    client_ip, request.method, request.url.path, full_sig,
                    label, conf, detector_source, action, response.status_code,
                    protocol=protocol, src_port=src_port, dst_port=dst_port,
                    user_agent=user_agent, geo=geo, latency_ms=latency_ms,
                )
            except Exception:
                pass
            await _notify_ws_throttled(force=(label != "NORMAL" and not is_flood_label))
        return response
    finally:
        _in_flight_requests = max(0, _in_flight_requests - 1)


@target_app.get("/hero.jpg")
def hero_image():
    img_path = Path(__file__).resolve().parents[1] / "data" / "hero_banner.jpg"
    if img_path.exists():
        return FileResponse(img_path, media_type="image/jpeg")
    return JSONResponse(status_code=404, content={"error": "hero image not found"})


@target_app.get("/product-img/{filename}")
def product_image(filename: str):
    safe_name = Path(filename).name
    img_path = Path(__file__).resolve().parents[1] / "data" / "products" / safe_name
    if img_path.exists():
        return FileResponse(img_path, media_type="image/jpeg")
    return JSONResponse(status_code=404, content={"error": "image not found"})


_CACHED_PRODUCTS: list | None = None


def _get_cached_products() -> list:
    global _CACHED_PRODUCTS
    if _CACHED_PRODUCTS is None:
        with sqlite3.connect(config.TARGET_DB_PATH, timeout=15.0) as conn:
            conn.row_factory = sqlite3.Row
            _CACHED_PRODUCTS = [
                dict(r)
                for r in conn.execute("SELECT id, name, category, price, image_url FROM products").fetchall()
            ]
    return _CACHED_PRODUCTS


@target_app.get("/", response_class=HTMLResponse)
async def home():
    shield_badge = (
        '<span class="badge badge-on">SHIELD: ACTIVE</span>'
        if config.SHIELD_ACTIVE
        else '<span class="badge badge-off">SHIELD: OFF</span>'
    )
    products = _get_cached_products()

    cards_html = "".join(
        f"""<div class="prod">
          <div class="thumb">
            <img src="{p['image_url']}" alt="{p['name']}" />
          </div>
          <div class="cat">{p['category'].upper()}</div>
          <div class="pname">{p['name']}</div>
          <div class="price">${p['price']:.2f}</div>
          <button class="pill-btn" onclick="addCart('{p['name']}', {p['price']})">Add to Cart</button>
        </div>"""
        for p in products
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>NovaWear — Modern Apparel Storefront</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{ font-family: Inter, system-ui, -apple-system, sans-serif; background:#f4f4f6; color:#1e293b; margin:0; }}
    header {{ background:#ffffff; border-bottom:1px solid #e5e7eb; display:flex; align-items:stretch; justify-content:space-between; position:sticky; top:0; z-index:20; }}
    .nav-left {{ display:flex; align-items:center; gap:22px; padding:12px 28px; flex:1; }}
    .nav-left a {{ color:#475569; text-decoration:none; font-size:13px; font-weight:600; }}
    .nav-left a:hover {{ color:#0f172a; }}
    .nav-right {{ background:#272c38; color:#fff; display:flex; align-items:center; gap:14px; padding:12px 24px; font-size:12px; }}
    .nav-btn {{ background:transparent; border:1px solid rgba(255,255,255,0.22); color:#fff; padding:5px 10px; border-radius:6px; cursor:pointer; font-size:11px; font-weight:600; }}
    .badge {{ padding:5px 11px; border-radius:999px; font-size:11px; font-weight:700; }}
    .badge-on {{ background:#10b981; color:#052e16; }}
    .badge-off {{ background:#f43f5e; color:#fff; }}
    .hero {{ position:relative; height:390px; background:#2e3440 url('/hero.jpg') center/cover no-repeat; display:flex; align-items:center; }}
    .hero::after {{ content:''; position:absolute; inset:0; background:linear-gradient(90deg, rgba(15,23,42,0.72) 0%, rgba(15,23,42,0.2) 55%, rgba(15,23,42,0.05) 100%); }}
    .hero-content {{ position:relative; z-index:2; max-width:1180px; width:100%; margin:0 auto; padding:0 40px; color:#fff; }}
    .hero-btn {{ display:inline-block; padding:10px 22px; border-radius:999px; font-size:12px; font-weight:700; text-decoration:none; margin-right:10px; }}
    .wrap {{ max-width:1180px; margin:0 auto; padding:24px 24px 40px; }}
    .strip {{ display:grid; grid-template-columns:repeat(6, minmax(150px, 1fr)); gap:14px; margin-top:-48px; position:relative; z-index:5; background:#fff; padding:16px; border-radius:14px; box-shadow:0 12px 30px rgba(15,23,42,0.08); margin-bottom:28px; }}
    @media (max-width: 960px) {{ .strip {{ grid-template-columns:repeat(2, 1fr); margin-top:16px; }} }}
    .prod {{ display:flex; flex-direction:column; gap:6px; text-align:center; }}
    .thumb {{ height:136px; border-radius:10px; overflow:hidden; background:#f8f1ee; }}
    .thumb img {{ width:100%; height:100%; object-fit:cover; display:block; }}
    .cat {{ font-size:10px; color:#94a3b8; font-weight:700; letter-spacing:1px; }}
    .pname {{ font-size:13px; font-weight:700; color:#0f172a; }}
    .price {{ font-size:13px; font-weight:700; color:#475569; }}
    .pill-btn {{ padding:6px 12px; border-radius:999px; border:none; background:#d183b4; color:#fff; font-size:11px; font-weight:700; cursor:pointer; }}
    .pill-btn:hover {{ background:#b96299; }}
    .search-bar {{ display:flex; gap:10px; margin-bottom:20px; background:#fff; padding:10px; border-radius:12px; border:1px solid #e2e8f0; }}
    input, select {{ padding:9px 12px; border-radius:8px; border:1px solid #cbd5e1; background:#f8fafc; color:#0f172a; font-size:13px; }}
    .dark-btn {{ padding:10px 18px; border-radius:8px; border:none; background:#272c38; color:#fff; font-weight:600; cursor:pointer; font-size:13px; }}
    .panels {{ display:grid; grid-template-columns:1fr 1fr; gap:20px; margin-bottom:20px; }}
    .card {{ background:#fff; border:1px solid #e2e8f0; border-radius:12px; padding:18px; }}
    pre {{ background:#111827; color:#67e8f9; border-radius:12px; padding:14px; overflow:auto; max-height:200px; font-size:12px; }}
    .modal {{ position:fixed; inset:0; background:rgba(15,23,42,0.65); display:none; align-items:center; justify-content:center; z-index:50; }}
    .modal.open {{ display:flex; }}
    .modal-box {{ background:#fff; border-radius:14px; padding:22px; width:420px; max-width:92vw; color:#0f172a; }}
  </style>
</head>
<body>
  <header>
    <div class="nav-left">
      <strong style="font-size:17px; color:#0f172a;">&#9635; NovaWear</strong>
      <a href="/" id="nav-home">Store</a>
      <a href="#catalog" id="nav-cat">Collection</a>
      <a href="/account" id="nav-acc">Personal Details</a>
      <a href="/uploads" id="nav-uploads">Document Upload</a>
      <select id="lang" onchange="setLang(this.value)" style="padding:4px 8px; font-size:11px;">
        <option value="en">EN</option>
        <option value="es">ES</option>
        <option value="fr">FR</option>
        <option value="hi">HI</option>
      </select>
    </div>
    <div class="nav-right">
      <button class="nav-btn" onclick="openCart()">Cart (<span id="cart-count">0</span>)</button>
      <button class="nav-btn" onclick="openSettings()">Settings</button>
      {shield_badge}
    </div>
  </header>

  <section class="hero">
    <div class="hero-content">
      <div style="font-size:11px; letter-spacing:2px; text-transform:uppercase; color:#f9d5c5; font-weight:700;">AUTUMN STUDIO COLLECTION</div>
      <h1 id="hero-title" style="font-size:34px; margin:8px 0 10px; max-width:460px; line-height:1.15;">Wear Comfort. Built for Everyday Style.</h1>
      <p style="font-size:13px; color:#e2e8f0; max-width:420px; margin:0 0 20px;">Curated studio hoodies, knitwear, and everyday essentials.</p>
      <a href="#catalog" class="hero-btn" style="background:#f3d5d1; color:#1e293b;" id="hero-cta">Shop Collection</a>
    </div>
  </section>

  <div class="wrap" id="catalog">
    <div class="strip">{cards_html}</div>

    <div class="search-bar">
      <input id="q" style="flex:1" placeholder="Search store catalog (e.g. hoodie, denim, or SQLi test...)" />
      <button class="dark-btn" onclick="doSearch()">Search</button>
    </div>

    <div class="panels">
      <div class="card">
        <h3 style="margin-top:0; font-size:15px;">Customer Account Login</h3>
        <input id="u" placeholder="Username" style="width:100%; margin-bottom:10px;" />
        <input id="p" type="password" placeholder="Password" style="width:100%; margin-bottom:10px;" />
        <button class="dark-btn" onclick="doLogin()">Sign In &amp; View Profile</button>
      </div>
      <div class="card">
        <h3 style="margin-top:0; font-size:15px;">Invoices &amp; Manuals (/files)</h3>
        <input id="f" value="readme.txt" style="width:100%; margin-bottom:10px;" />
        <button class="dark-btn" onclick="doFile()">Open File</button>
      </div>
    </div>

    <div class="card" style="margin-bottom:20px; display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:14px;">
      <div>
        <h3 style="margin:0 0 4px; font-size:15px;">Document Verification &amp; Upload Portal (/uploads)</h3>
        <p style="margin:0; font-size:12px; color:#64748b;">Upload receipts, PDFs, or images — or test disallowed script uploads (<code>.php</code>) against SOVREN Shield.</p>
      </div>
      <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
        <input id="quick-file" type="file" style="padding:6px; font-size:12px;" />
        <button class="dark-btn" onclick="doQuickUpload()">Upload &amp; Inspect</button>
        <a href="/uploads" style="padding:10px 14px; border-radius:8px; border:1px solid #cbd5e1; color:#0f172a; text-decoration:none; font-size:12px; font-weight:600;">Open Upload Portal &rarr;</a>
      </div>
    </div>
    <pre id="out">Storefront response log...</pre>
  </div>

  <!-- Cart & Demo Payment Gateway Modal -->
  <div id="cart-modal" class="modal">
    <div class="modal-box">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
        <h3 style="margin:0;">Shopping Cart &amp; Payment Gateway</h3>
        <button onclick="closeModal('cart-modal')" style="background:none; border:none; font-size:18px; cursor:pointer;">&times;</button>
      </div>
      <div id="cart-items" style="font-size:13px; margin-bottom:12px; max-height:140px; overflow:auto;"></div>
      <div style="font-weight:700; margin-bottom:12px;">Total: $<span id="cart-total">0.00</span></div>
      <div style="border-top:1px solid #e2e8f0; padding-top:12px; font-size:12px;">
        <div style="font-weight:700; margin-bottom:6px;">Payment Method (Demo Gateway)</div>
        <select id="pay-method" style="width:100%; margin-bottom:8px;">
          <option>Demo Card (Visa / Mastercard)</option>
          <option>Demo UPI</option>
          <option>Demo NetBanking</option>
        </select>
        <input id="card-num" placeholder="Demo Card / UPI ID (e.g. 4242-****-4242)" style="width:100%; margin-bottom:10px;" />
        <button class="dark-btn" style="width:100%;" onclick="payNow()">Pay Now (Demo Checkout)</button>
      </div>
    </div>
  </div>

  <!-- Store Settings Modal -->
  <div id="settings-modal" class="modal">
    <div class="modal-box">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
        <h3 style="margin:0;">Storefront Settings</h3>
        <button onclick="closeModal('settings-modal')" style="background:none; border:none; font-size:18px; cursor:pointer;">&times;</button>
      </div>
      <div style="font-size:13px; space-y:10px;">
        <div style="margin-bottom:10px;">
          <label style="display:block; margin-bottom:4px; font-weight:600;">Currency</label>
          <select style="width:100%;"><option>USD ($)</option><option>INR (&#8377;)</option><option>EUR (&euro;)</option></select>
        </div>
        <div style="margin-bottom:12px;">
          <label><input type="checkbox" checked /> Email order notifications</label>
        </div>
        <button class="dark-btn" style="width:100%;" onclick="closeModal('settings-modal')">Save Preferences</button>
      </div>
    </div>
  </div>

  <script>
    const I18N = {{
      en: {{ title: 'Wear Comfort. Built for Everyday Style.', cta: 'Shop Collection', acc: 'Personal Details' }},
      es: {{ title: 'Viste Comodidad. Estilo Diario.', cta: 'Ver Colección', acc: 'Detalles Personales' }},
      fr: {{ title: 'Confort & Style au Quotidien.', cta: 'Voir la Collection', acc: 'Détails Personnels' }},
      hi: {{ title: 'आराम और आधुनिक स्टाइल।', cta: 'कलेक्शन देखें', acc: 'व्यक्तिगत विवरण' }}
    }};
    function setLang(l) {{
      const t = I18N[l] || I18N.en;
      document.getElementById('hero-title').textContent = t.title;
      document.getElementById('hero-cta').textContent = t.cta;
      document.getElementById('nav-acc').textContent = t.acc;
    }}
    let cart = [];
    function addCart(name, price) {{
      cart.push({{ name, price }});
      document.getElementById('cart-count').textContent = cart.length;
      document.getElementById('out').textContent = 'Added to cart: ' + name + ' ($' + price.toFixed(2) + ')';
    }}
    function openCart() {{
      const el = document.getElementById('cart-items');
      el.innerHTML = cart.length ? cart.map((c, i) => '<div style="display:flex;justify-content:space-between;padding:4px 0;"><span>' + c.name + '</span><span>$' + c.price.toFixed(2) + '</span></div>').join('') : 'Your cart is empty.';
      document.getElementById('cart-total').textContent = cart.reduce((s, c) => s + c.price, 0).toFixed(2);
      document.getElementById('cart-modal').classList.add('open');
    }}
    function openSettings() {{ document.getElementById('settings-modal').classList.add('open'); }}
    function closeModal(id) {{ document.getElementById(id).classList.remove('open'); }}
    function payNow() {{
      const total = document.getElementById('cart-total').textContent;
      const m = document.getElementById('pay-method').value;
      closeModal('cart-modal');
      cart = [];
      document.getElementById('cart-count').textContent = '0';
      document.getElementById('out').textContent = 'DEMO PAYMENT SUCCESS: $' + total + ' via ' + m;
    }}
    async function show(res) {{
      const txt = await res.text();
      document.getElementById('out').textContent = 'HTTP ' + res.status + '\\n' + txt;
    }}
    async function doSearch() {{ show(await fetch('/search?q=' + encodeURIComponent(document.getElementById('q').value))); }}
    async function doLogin() {{
      const res = await fetch('/login', {{
        method: 'POST',
        headers: {{'Content-Type': 'application/json'}},
        body: JSON.stringify({{username: document.getElementById('u').value, password: document.getElementById('p').value}})
      }});
      const txt = await res.text();
      document.getElementById('out').textContent = 'HTTP ' + res.status + '\\n' + txt;
      if (res.status === 200) {{
        const data = JSON.parse(txt);
        if (data.authenticated && data.user) {{
          window.location.href = '/account?user=' + encodeURIComponent(data.user.username);
        }}
      }}
    }}
    async function doFile() {{ show(await fetch('/files?name=' + encodeURIComponent(document.getElementById('f').value))); }}
    async function doQuickUpload() {{
      const inp = document.getElementById('quick-file');
      if (!inp.files || !inp.files.length) {{
        document.getElementById('out').textContent = 'Please choose a file first (PDF, PNG, JPG, TXT, or PHP test file).';
        return;
      }}
      const fd = new FormData();
      fd.append('file', inp.files[0]);
      show(await fetch('/upload', {{ method: 'POST', body: fd }}));
    }}
  </script>
</body>
</html>"""


@target_app.get("/account", response_class=HTMLResponse)
def account_page(user: str = ""):
    if not user:
        return """<html><body style="font-family:sans-serif;padding:40px;background:#f8fafc;">
        <h2>Please Sign In First</h2>
        <p>Log in on the <a href="/">NovaWear Storefront</a> to view your Personal &amp; Bank Details.</p>
        </body></html>"""

    with sqlite3.connect(config.TARGET_DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM users WHERE username = ?", (user,)).fetchone()
    if not row:
        return HTMLResponse("<h3>User not found</h3><a href='/'>Back</a>", status_code=404)
    u = dict(row)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Personal Details — {u['full_name']}</title>
  <style>
    body {{ font-family: Inter, system-ui, sans-serif; background:#f4f4f6; color:#0f172a; margin:0; padding:32px; }}
    .card {{ max-width:760px; margin:0 auto; background:#fff; border:1px solid #e2e8f0; border-radius:16px; padding:28px; box-shadow:0 10px 25px rgba(15,23,42,0.06); }}
    .head {{ display:flex; align-items:center; gap:20px; border-bottom:1px solid #e2e8f0; padding-bottom:20px; margin-bottom:20px; }}
    .avatar {{ width:92px; height:92px; border-radius:50%; object-fit:cover; border:3px solid #d183b4; }}
    .grid {{ display:grid; grid-template-columns:1fr 1fr; gap:16px; font-size:14px; }}
    .box {{ background:#f8fafc; border:1px solid #e2e8f0; border-radius:10px; padding:14px; }}
    .lbl {{ font-size:11px; color:#64748b; text-transform:uppercase; font-weight:700; margin-bottom:4px; }}
  </style>
</head>
<body>
  <div class="card">
    <div style="display:flex; justify-content:space-between; margin-bottom:14px;">
      <span style="font-size:12px; color:#2563eb; font-weight:700;">NOVAWER CUSTOMER PORTAL // PERSONAL DETAILS</span>
      <a href="/" style="color:#0f172a; text-decoration:none; font-size:13px; font-weight:600;">&larr; Back to Storefront</a>
    </div>
    <div class="head">
      <img class="avatar" src="{u['avatar_url']}" alt="{u['full_name']}" />
      <div>
        <h2 style="margin:0 0 4px;">{u['full_name']}</h2>
        <div style="color:#64748b; font-size:13px;">@{u['username']} &bull; {u['email']} &bull; Role: {u['role']}</div>
      </div>
    </div>
    <div class="grid">
      <div class="box"><div class="lbl">Age</div><div>{u['age']} years</div></div>
      <div class="box"><div class="lbl">Mobile Number</div><div>{u.get('mobile', '+1 (415) 555-0194')}</div></div>
      <div class="box"><div class="lbl">Account Role</div><div>{u['role']}</div></div>
      <div class="box"><div class="lbl">Email</div><div>{u['email']}</div></div>
      <div class="box" style="grid-column:1 / -1;"><div class="lbl">Shipping &amp; Billing Address</div><div>{u['address']}</div></div>
      <div class="box"><div class="lbl">Bank Name (Demo)</div><div>{u['bank_name']}</div></div>
      <div class="box"><div class="lbl">Bank Account (Demo)</div><div><code>{u['bank_account']}</code></div></div>
    </div>
  </div>
</body>
</html>"""


@target_app.api_route("/admin", methods=["GET", "POST"], response_class=HTMLResponse)
async def admin_panel(request: Request):
    error_html = ""
    authenticated = False

    if request.method == "POST":
        raw_body = (await request.body()).decode("utf-8", errors="ignore")
        form = parse_qs(raw_body)
        pw = (form.get("password", [""])[0]).strip()
        if pw == "Sup3rS3cr3t!":
            authenticated = True
        else:
            error_html = '<div style="color:#be123c;font-weight:600;margin-bottom:12px;">Invalid admin password.</div>'

    if not authenticated:
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>NovaWear Admin Login</title>
  <style>
    body {{ font-family: Inter, system-ui, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; }}
    .box {{ background:#1e293b; border:1px solid #334155; border-radius:14px; padding:28px; width:360px; }}
    input {{ width:100%; box-sizing:border-box; padding:10px 12px; border-radius:8px; border:1px solid #475569; background:#0f172a; color:#fff; margin:10px 0 14px; }}
    button {{ width:100%; padding:10px; border-radius:8px; border:none; background:#2563eb; color:#fff; font-weight:700; cursor:pointer; }}
  </style>
</head>
<body>
  <form method="POST" action="/admin" class="box">
    <h2 style="margin:0 0 6px;">NovaWear Admin Portal</h2>
    <p style="margin:0 0 14px; color:#94a3b8; font-size:13px;">Enter administrator password to access Customer Credentials DB.</p>
    {error_html}
    <input type="password" name="password" placeholder="Admin Password" required />
    <button type="submit">Unlock Customer Database</button>
    <div style="margin-top:14px; text-align:center;">
      <a href="/" style="color:#38bdf8; font-size:12px; text-decoration:none;">&larr; Return to Storefront</a>
    </div>
  </form>
</body>
</html>"""

    with sqlite3.connect(config.TARGET_DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        users = [dict(r) for r in conn.execute("SELECT id, username, password, role, email FROM users").fetchall()]
    rows_html = "".join(
        f"<tr><td>{u['id']}</td><td>{u['username']}</td><td><code>{u['password']}</code></td><td>{u['role']}</td><td>{u['email']}</td></tr>"
        for u in users
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>NovaCart Admin — Customer Database</title>
  <style>
    body {{ font-family: Inter, system-ui, sans-serif; background:#f8fafc; color:#0f172a; margin:0; padding:32px; }}
    .wrap {{ max-width:900px; margin:0 auto; background:#fff; border:1px solid #e2e8f0; border-radius:14px; padding:24px; }}
    table {{ width:100%; border-collapse:collapse; margin-top:16px; font-size:14px; }}
    th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid #e2e8f0; }}
    th {{ background:#f1f5f9; color:#334155; font-size:12px; text-transform:uppercase; }}
    code {{ background:#ffe4e6; color:#be123c; padding:2px 6px; border-radius:4px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div style="display:flex; justify-content:space-between; align-items:center;">
      <h2 style="margin:0">NovaWear Admin — Customer Credentials DB</h2>
      <a href="/" style="color:#2563eb; text-decoration:none; font-weight:600;">&larr; Back to Store</a>
    </div>
    <p style="color:#64748b; font-size:13px;">Stored customer accounts in SQLite (<code>users</code> table). When Shield is OFF, SQLi can extract this table.</p>
    <table>
      <thead><tr><th>ID</th><th>Username</th><th>Password</th><th>Role</th><th>Email</th></tr></thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>
</body>
</html>"""


@target_app.get("/api/users")
def list_users_vulnerable():
    with sqlite3.connect(config.TARGET_DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        users = [dict(r) for r in conn.execute("SELECT id, username, password, role, email FROM users").fetchall()]
    return {"users": users}


@target_app.get("/search")
def search_products(q: str = ""):
    # Intentionally vulnerable SQL query when Shield is OFF for live demo proof!
    with sqlite3.connect(config.TARGET_DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                f"SELECT id, name, category, price FROM products WHERE name LIKE '%{q}%' OR category LIKE '%{q}%'"
            ).fetchall()
            return {"query": q, "results": [dict(r) for r in rows]}
        except Exception as exc:
            return JSONResponse(status_code=500, content={"sql_error": str(exc)})


@target_app.post("/login")
async def login(request: Request):
    data = await request.json() if "application/json" in request.headers.get("content-type", "") else {}
    user = str(data.get("username", ""))
    pw = str(data.get("password", ""))
    # Intentionally vulnerable SQL login when Shield is OFF
    with sqlite3.connect(config.TARGET_DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute(
                f"SELECT id, username, role, email FROM users WHERE username = '{user}' AND password = '{pw}'"
            ).fetchone()
            if row:
                return {"authenticated": True, "user": dict(row)}
            return JSONResponse(status_code=401, content={"authenticated": False, "error": "Invalid login"})
        except Exception as exc:
            return JSONResponse(status_code=500, content={"sql_error": str(exc)})


@target_app.get("/files")
def read_file_demo(name: str = "readme.txt"):
    # Simulated sensitive file leak when Shield is OFF and path traversal is used
    if ".." in name or "passwd" in name or ".env" in name:
        return {
            "warning": "VULNERABLE_TRAVERSAL_SUCCEEDED (Shield OFF)",
            "file": name,
            "content": "root:x:0:0:root:/root:/bin/bash\nDB_SECRET=target_demo_secret",
        }
    return {"file": name, "content": f"Sample public document: {name}"}


def _ensure_uploads_table() -> None:
    with sqlite3.connect(config.TARGET_DB_PATH, timeout=10.0) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS uploaded_documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                extension TEXT NOT NULL,
                content_type TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                inspection_status TEXT NOT NULL,
                uploaded_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


@target_app.get("/api/uploads")
def list_uploaded_documents():
    _ensure_uploads_table()
    with sqlite3.connect(config.TARGET_DB_PATH, timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, filename, extension, content_type, size_bytes, sha256, inspection_status, uploaded_at "
                "FROM uploaded_documents ORDER BY id DESC LIMIT 30"
            ).fetchall()
        ]
    return {"uploads": rows}


@target_app.post("/upload")
async def upload_document(request: Request):
    """Receive uploaded documents, inspect type/signatures, and record safe metadata without executing scripts."""
    _ensure_uploads_table()
    upload_info = getattr(request.state, "upload_info", None)
    if not upload_info:
        body_bytes = await request.body()
        upload_info = _parse_upload_payload(request.headers.get("content-type", ""), body_bytes)

    if not upload_info:
        return JSONResponse(status_code=400, content={"uploaded": False, "error": "No file payload provided"})

    filename = Path(upload_info["filename"]).name or "unnamed.bin"
    ext = Path(filename).suffix.lower() or "(none)"
    part_ct = upload_info["content_type"]
    data: bytes = upload_info["data"]
    size_bytes = len(data)
    digest = hashlib.sha256(data).hexdigest()

    head_lower = data[:4096].decode("utf-8", errors="ignore").lower()
    has_script_sig = any(m in head_lower for m in ("<?php", "<?=", "<script", "onerror=", "onload="))

    if ext in _DISALLOWED_UPLOAD_EXTS or has_script_sig:
        inspection_status = "EXECUTION_DONE (Simulated - Shield OFF)"
    elif ext in _SAFE_DOCUMENT_EXTS:
        inspection_status = "VERIFIED_SAFE"
    else:
        inspection_status = "UNVERIFIED_EXTENSION"

    ts = _now_iso()
    with sqlite3.connect(config.TARGET_DB_PATH, timeout=10.0) as conn:
        conn.execute(
            """
            INSERT INTO uploaded_documents (
                filename, extension, content_type, size_bytes, sha256, inspection_status, uploaded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (filename, ext, part_ct, size_bytes, digest, inspection_status, ts),
        )
        conn.commit()

    resp = {
        "uploaded": True,
        "shield_active": config.SHIELD_ACTIVE,
        "filename": filename,
        "extension": ext,
        "content_type": part_ct,
        "size_bytes": size_bytes,
        "sha256": digest,
        "inspection_status": inspection_status,
        "uploaded_at": ts,
    }
    if ext in _DISALLOWED_UPLOAD_EXTS or has_script_sig:
        resp.update(
            {
                "executed": True,
                "warning": "SIMULATED_SCRIPT_EXECUTION_DONE (Shield OFF)",
                "simulated_output": f"Execution done (simulated for {filename} — Shield is OFF). Enable SOVREN Shield to block.",
                "simulated_url": f"/uploads/{filename}",
            }
        )
    return resp


@target_app.get("/uploads/{filename}")
def access_uploaded_document(filename: str):
    """Simulated uploaded file access endpoint: shows simulated execution when Shield is OFF; blocked by Shield when ON."""
    _ensure_uploads_table()
    safe_name = Path(filename).name
    ext = Path(safe_name).suffix.lower() or "(none)"
    with sqlite3.connect(config.TARGET_DB_PATH, timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT id, filename, extension, content_type, size_bytes, sha256, inspection_status, uploaded_at "
            "FROM uploaded_documents WHERE filename = ? ORDER BY id DESC LIMIT 1",
            (safe_name,),
        ).fetchone()
    if not row:
        return JSONResponse(status_code=404, content={"error": f"Uploaded file '{safe_name}' not found"})
    if ext in _DISALLOWED_UPLOAD_EXTS or "EXECUTION_DONE" in row["inspection_status"] or "FLAGGED" in row["inspection_status"]:
        return {
            "executed": True,
            "shield_active": config.SHIELD_ACTIVE,
            "warning": "SIMULATED_SCRIPT_EXECUTION_DONE (Shield OFF)",
            "filename": safe_name,
            "status": "Execution done (simulated — Shield is OFF). Enable SOVREN Shield to block.",
            "sha256": row["sha256"],
        }
    return {"file": dict(row), "status": "VERIFIED_SAFE"}


@target_app.get("/uploads", response_class=HTMLResponse)
def uploads_page():
    _ensure_uploads_table()
    shield_badge = (
        '<span class="badge badge-on">SHIELD: ACTIVE</span>'
        if config.SHIELD_ACTIVE
        else '<span class="badge badge-off">SHIELD: OFF</span>'
    )
    with sqlite3.connect(config.TARGET_DB_PATH, timeout=10.0) as conn:
        conn.row_factory = sqlite3.Row
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, filename, extension, content_type, size_bytes, sha256, inspection_status, uploaded_at "
                "FROM uploaded_documents ORDER BY id DESC LIMIT 20"
            ).fetchall()
        ]

    rows_html = "".join(
        f"<tr>"
        f"<td>{r['id']}</td>"
        f"<td><code>{html.escape(r['filename'])}</code></td>"
        f"<td>{html.escape(r['extension'])}</td>"
        f"<td>{html.escape(r['content_type'])}</td>"
        f"<td>{r['size_bytes']} B</td>"
        f"<td><code>{r['sha256'][:12]}...</code></td>"
        f"<td><span class=\"st {'st-warn' if ('FLAGGED' in r['inspection_status'] or 'EXECUTION_DONE' in r['inspection_status']) else 'st-ok'}\">{html.escape(r['inspection_status'])}</span></td>"
        f"<td>{html.escape(r['uploaded_at'])}</td>"
        f"</tr>"
        for r in rows
    ) or '<tr><td colspan="8" style="text-align:center;color:#94a3b8;padding:20px;">No documents uploaded yet.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>NovaWear — Document Upload &amp; Inspection Portal</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{ font-family: Inter, system-ui, -apple-system, sans-serif; background:#f4f4f6; color:#0f172a; margin:0; }}
    header {{ background:#ffffff; border-bottom:1px solid #e5e7eb; display:flex; align-items:stretch; justify-content:space-between; }}
    .nav-left {{ display:flex; align-items:center; gap:22px; padding:12px 28px; }}
    .nav-left a {{ color:#475569; text-decoration:none; font-size:13px; font-weight:600; }}
    .nav-left a:hover {{ color:#0f172a; }}
    .nav-right {{ background:#272c38; color:#fff; display:flex; align-items:center; gap:14px; padding:12px 24px; font-size:12px; }}
    .badge {{ padding:5px 11px; border-radius:999px; font-size:11px; font-weight:700; }}
    .badge-on {{ background:#10b981; color:#052e16; }}
    .badge-off {{ background:#f43f5e; color:#fff; }}
    .wrap {{ max-width:1040px; margin:28px auto; padding:0 20px; }}
    .grid {{ display:grid; grid-template-columns:1.1fr 0.9fr; gap:20px; margin-bottom:22px; }}
    @media (max-width: 860px) {{ .grid {{ grid-template-columns:1fr; }} }}
    .card {{ background:#fff; border:1px solid #e2e8f0; border-radius:14px; padding:22px; box-shadow:0 8px 24px rgba(15,23,42,0.05); }}
    .dropzone {{ border:2px dashed #cbd5e1; border-radius:12px; padding:26px 18px; text-align:center; background:#f8fafc; cursor:pointer; transition:border-color 0.2s; }}
    .dropzone:hover {{ border-color:#6366f1; }}
    .btn {{ padding:10px 16px; border-radius:8px; border:none; font-weight:600; font-size:13px; cursor:pointer; }}
    .btn-dark {{ background:#272c38; color:#fff; }}
    .btn-sample {{ background:#f1f5f9; color:#1e293b; border:1px solid #cbd5e1; font-size:12px; padding:8px 12px; }}
    .btn-warn {{ background:#fff1f2; color:#be123c; border:1px solid #fecdd3; font-size:12px; padding:8px 12px; }}
    pre {{ background:#0f172a; color:#67e8f9; border-radius:10px; padding:14px; font-size:12px; overflow:auto; max-height:190px; margin:0; }}
    table {{ width:100%; border-collapse:collapse; font-size:12.5px; margin-top:10px; }}
    th, td {{ text-align:left; padding:10px 10px; border-bottom:1px solid #e2e8f0; }}
    th {{ background:#f8fafc; color:#475569; font-size:11px; text-transform:uppercase; }}
    .st {{ padding:3px 8px; border-radius:999px; font-size:11px; font-weight:600; }}
    .st-ok {{ background:#dcfce7; color:#166534; }}
    .st-warn {{ background:#ffe4e6; color:#be123c; }}
  </style>
</head>
<body>
  <header>
    <div class="nav-left">
      <strong style="font-size:17px; color:#0f172a;">&#9635; NovaWear</strong>
      <a href="/">Store</a>
      <a href="/account">Personal Details</a>
      <a href="/uploads" style="color:#0f172a; text-decoration:underline;">Document Upload</a>
    </div>
    <div class="nav-right">
      <span>SOVREN Inline Inspection</span>
      {shield_badge}
    </div>
  </header>

  <div class="wrap">
    <div class="grid">
      <div class="card">
        <h2 style="margin:0 0 6px; font-size:18px;">Customer Document Upload</h2>
        <p style="margin:0 0 14px; font-size:13px; color:#64748b;">
          Upload verification documents (<strong>PDF, PNG, JPG, TXT</strong>) or test how SOVREN Shield inspects disallowed script extensions (<strong>.php</strong>). Uploaded files are inspected safely in memory and never executed.
        </p>
        <div class="dropzone" onclick="document.getElementById('doc-input').click()">
          <div style="font-size:14px; font-weight:600; color:#1e293b;" id="file-label">Click to select a file (PDF, Image, TXT, or PHP test file)</div>
          <div style="font-size:12px; color:#64748b; margin-top:4px;" id="file-meta">Supported safe docs: .pdf, .png, .jpg, .txt</div>
          <input id="doc-input" type="file" style="display:none" onchange="onFilePick()" />
        </div>
        <div style="display:flex; gap:10px; margin-top:14px; flex-wrap:wrap;">
          <button class="btn btn-dark" onclick="uploadSelected()">Upload &amp; Inspect File</button>
          <button class="btn btn-sample" onclick="sendSample('invoice_2026.pdf', 'application/pdf', '%PDF-1.4 NovaWear Demo Invoice')">Sample PDF</button>
          <button class="btn btn-sample" onclick="sendSample('receipt.png', 'image/png', 'PNG_DEMO_IMAGE')">Sample PNG</button>
          <button class="btn btn-warn" onclick="sendSample('probe_test.php', 'application/x-php', '&lt;?php echo \\'demo\\'; ?&gt;')">Test .php Upload</button>
        </div>
      </div>

      <div class="card" style="display:flex; flex-direction:column; gap:10px;">
        <h3 style="margin:0; font-size:15px;">Live Shield &amp; Upload Response</h3>
        <pre id="upload-out">Select a document or click a sample button to inspect the response...</pre>
      </div>
    </div>

    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:center;">
        <h3 style="margin:0; font-size:15px;">Uploaded Documents Ledger (Metadata Only)</h3>
        <button class="btn btn-sample" onclick="refreshLedger()">Refresh</button>
      </div>
      <table>
        <thead>
          <tr><th>ID</th><th>Filename</th><th>Ext</th><th>MIME Type</th><th>Size</th><th>SHA-256</th><th>Inspection Status</th><th>Timestamp</th></tr>
        </thead>
        <tbody id="ledger-body">{rows_html}</tbody>
      </table>
    </div>
  </div>

  <script>
    function onFilePick() {{
      const inp = document.getElementById('doc-input');
      if (inp.files && inp.files.length) {{
        const f = inp.files[0];
        document.getElementById('file-label').textContent = f.name;
        document.getElementById('file-meta').textContent = (f.type || 'unknown MIME') + ' • ' + f.size + ' bytes';
      }}
    }}
    async function uploadSelected() {{
      const inp = document.getElementById('doc-input');
      if (!inp.files || !inp.files.length) {{
        document.getElementById('upload-out').textContent = 'Please select a file first.';
        return;
      }}
      const fd = new FormData();
      fd.append('file', inp.files[0]);
      const res = await fetch('/upload', {{ method: 'POST', body: fd }});
      await renderRes(res);
    }}
    async function sendSample(name, ct, content) {{
      const blob = new Blob([content], {{ type: ct }});
      const fd = new FormData();
      fd.append('file', blob, name);
      const res = await fetch('/upload', {{ method: 'POST', body: fd }});
      await renderRes(res);
    }}
    async function renderRes(res) {{
      const txt = await res.text();
      document.getElementById('upload-out').textContent = 'HTTP ' + res.status + '\\n' + txt;
      await refreshLedger();
    }}
    function esc(s) {{
      return String(s).replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
    }}
    async function refreshLedger() {{
      const res = await fetch('/api/uploads');
      if (!res.ok) return;
      const data = await res.json();
      const tbody = document.getElementById('ledger-body');
      if (!data.uploads || !data.uploads.length) {{
        tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;color:#94a3b8;padding:20px;">No documents uploaded yet.</td></tr>';
        return;
      }}
      tbody.innerHTML = data.uploads.map(r => {{
        const cls = (r.inspection_status.includes('FLAGGED') || r.inspection_status.includes('EXECUTION_DONE')) ? 'st-warn' : 'st-ok';
        return '<tr><td>' + Number(r.id) + '</td><td><code>' + esc(r.filename) + '</code></td><td>' + esc(r.extension) + '</td><td>' + esc(r.content_type) + '</td><td>' + Number(r.size_bytes) + ' B</td><td><code>' + esc(String(r.sha256).slice(0,12)) + '...</code></td><td><span class="st ' + cls + '">' + esc(r.inspection_status) + '</span></td><td>' + esc(r.uploaded_at) + '</td></tr>';
      }}).join('');
    }}
  </script>
</body>
</html>"""

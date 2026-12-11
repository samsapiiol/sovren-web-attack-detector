import asyncio
import ipaddress
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, Tuple

import httpx

from .state import config

# Simple in-memory GeoIP cache to avoid repeated external lookups
_GEO_CACHE: Dict[str, Dict[str, Any]] = {}
_GEO_BG_INFLIGHT: int = 0

# Representative multi-country public CIDR / first-octet blocks for instant zero-latency GeoIP
_MULTI_COUNTRY_BLOCKS: Tuple[Tuple[str, Dict[str, Any]], ...] = (
    ("8.8.0.0/16", {"country": "United States", "city": "Mountain View, CA", "lat": 37.386, "lon": -122.084, "isp": "Google LLC", "asn": "AS15169"}),
    ("1.1.1.0/24", {"country": "Australia", "city": "Sydney", "lat": -33.868, "lon": 151.209, "isp": "Cloudflare / APNIC", "asn": "AS13335"}),
    ("45.33.0.0/16", {"country": "United States", "city": "Dallas, TX", "lat": 32.776, "lon": -96.797, "isp": "Akamai / Linode", "asn": "AS63949"}),
    ("49.36.0.0/16", {"country": "India", "city": "Mumbai", "lat": 19.076, "lon": 72.877, "isp": "Reliance Jio", "asn": "AS55836"}),
    ("103.21.244.0/22", {"country": "India", "city": "Bengaluru", "lat": 12.972, "lon": 77.595, "isp": "Cloudflare India", "asn": "AS13335"}),
    ("185.220.100.0/22", {"country": "Germany", "city": "Frankfurt", "lat": 50.110, "lon": 8.682, "isp": "Tor Exit / Hetzner", "asn": "AS24940"}),
    ("91.108.4.0/22", {"country": "Netherlands", "city": "Amsterdam", "lat": 52.367, "lon": 4.904, "isp": "Telegram / RIPE", "asn": "AS62041"}),
    ("51.140.0.0/16", {"country": "United Kingdom", "city": "London", "lat": 51.507, "lon": -0.127, "isp": "Microsoft Azure UK", "asn": "AS8075"}),
    ("54.95.0.0/16", {"country": "Japan", "city": "Tokyo", "lat": 35.676, "lon": 139.650, "isp": "Amazon AWS Tokyo", "asn": "AS16509"}),
    ("13.228.0.0/16", {"country": "Singapore", "city": "Singapore", "lat": 1.352, "lon": 103.819, "isp": "Amazon AWS SG", "asn": "AS16509"}),
    ("177.71.0.0/16", {"country": "Brazil", "city": "Sao Paulo", "lat": -23.550, "lon": -46.633, "isp": "AWS South America", "asn": "AS16509"}),
    ("51.91.0.0/16", {"country": "France", "city": "Paris", "lat": 48.856, "lon": 2.352, "isp": "OVHcloud SAS", "asn": "AS16276"}),
    ("14.139.0.0/16", {"country": "India", "city": "New Delhi", "lat": 28.613, "lon": 77.209, "isp": "NKN Core Network", "asn": "AS55824"}),
    ("211.233.0.0/16", {"country": "South Korea", "city": "Seoul", "lat": 37.566, "lon": 126.978, "isp": "KT / Korea Telecom", "asn": "AS4766"}),
    ("99.79.0.0/16", {"country": "Canada", "city": "Toronto", "lat": 43.653, "lon": -79.383, "isp": "Amazon AWS Canada", "asn": "AS16509"}),
    ("203.0.113.0/24", {"country": "Germany", "city": "Berlin (Lab)", "lat": 52.520, "lon": 13.405, "isp": "TEST-NET-3 Lab", "asn": "AS64513"}),
    ("198.51.100.0/24", {"country": "United Kingdom", "city": "Manchester (Lab)", "lat": 53.480, "lon": -2.242, "isp": "TEST-NET-2 Lab", "asn": "AS64512"}),
    ("192.0.2.0/24", {"country": "Japan", "city": "Osaka (Lab)", "lat": 34.693, "lon": 135.502, "isp": "TEST-NET-1 Lab", "asn": "AS64511"}),
)
_PARSED_COUNTRY_NETS = tuple(
    (ipaddress.ip_network(cidr), meta) for cidr, meta in _MULTI_COUNTRY_BLOCKS
)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def classify_ip_locally(ip: str) -> Dict[str, Any]:
    """Classify loopback, private/WSL, or public IP without external calls."""
    try:
        addr = ipaddress.ip_address(ip.strip())
        if addr.is_loopback:
            return {
                "country": "Loopback (Localhost)",
                "city": "127.0.0.1 / ::1",
                "lat": 0.0,
                "lon": 0.0,
                "isp": "Local Machine Loopback",
                "asn": "LOOPBACK",
                "is_public": False,
            }
        if addr.is_private:
            first_octet = int(str(addr).split(".")[0]) if addr.version == 4 else 0
            label = "WSL2 / Virtual Bridge" if first_octet == 172 else "Private LAN / Lab"
            return {
                "country": "Private Network",
                "city": label,
                "lat": 0.0,
                "lon": 0.0,
                "isp": "Internal Subnet",
                "asn": "RFC1918",
                "is_public": False,
            }
        for net, meta in _PARSED_COUNTRY_NETS:
            if addr in net:
                return {**meta, "is_public": True}
        return {
            "country": "Public IP (Unresolved)",
            "city": "External Host",
            "lat": 0.0,
            "lon": 0.0,
            "isp": "External Network",
            "asn": "PUBLIC",
            "is_public": True,
        }
    except ValueError:
        return {
            "country": "Unknown",
            "city": "Invalid IP",
            "lat": 0.0,
            "lon": 0.0,
            "isp": "Unknown",
            "asn": "UNKNOWN",
            "is_public": False,
        }


async def _bg_enrich_geoip(clean_ip: str) -> None:
    """Best-effort background GeoIP enrichment that never blocks request handling."""
    global _GEO_BG_INFLIGHT
    if _GEO_BG_INFLIGHT >= 4:
        return
    _GEO_BG_INFLIGHT += 1
    try:
        async with httpx.AsyncClient(timeout=1.5) as client:
            r = await client.get(
                f"http://ip-api.com/json/{clean_ip}?fields=status,country,city,lat,lon,isp,as"
            )
        if r.status_code == 200:
            j = r.json()
            if j.get("status") == "success":
                _GEO_CACHE[clean_ip] = {
                    "country": j.get("country") or "Public IP",
                    "city": j.get("city") or "Unknown City",
                    "lat": float(j.get("lat") or 0.0),
                    "lon": float(j.get("lon") or 0.0),
                    "isp": j.get("isp") or "External ISP",
                    "asn": (j.get("as") or "PUBLIC").split(" ")[0],
                    "is_public": True,
                }
    except Exception:
        pass
    finally:
        _GEO_BG_INFLIGHT = max(0, _GEO_BG_INFLIGHT - 1)


def resolve_geoip_fast(ip: str, schedule_bg: bool = False) -> Dict[str, Any]:
    """Zero-latency GeoIP resolution from cache or multi-country table (never blocks)."""
    clean_ip = ip.strip()
    if clean_ip in _GEO_CACHE:
        return _GEO_CACHE[clean_ip]

    local_info = classify_ip_locally(clean_ip)
    if len(_GEO_CACHE) > 10000:
        _GEO_CACHE.clear()
    _GEO_CACHE[clean_ip] = local_info

    if (
        schedule_bg
        and local_info["is_public"]
        and local_info["country"] == "Public IP (Unresolved)"
        and config.GEOIP_ENRICHMENT_ENABLED
        and _GEO_BG_INFLIGHT < 4
    ):
        try:
            asyncio.get_running_loop().create_task(_bg_enrich_geoip(clean_ip))
        except RuntimeError:
            pass
    return local_info


async def resolve_geoip(ip: str) -> Dict[str, Any]:
    """Resolve GeoIP details for public IPs (cached), or classify local/private IPs."""
    clean_ip = ip.strip()
    if clean_ip in _GEO_CACHE:
        return _GEO_CACHE[clean_ip]

    local_info = classify_ip_locally(clean_ip)
    if not local_info["is_public"] or not config.GEOIP_ENRICHMENT_ENABLED:
        _GEO_CACHE[clean_ip] = local_info
        return local_info

    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            r = await client.get(
                f"http://ip-api.com/json/{clean_ip}?fields=status,country,city,lat,lon,isp,as"
            )
        if r.status_code == 200:
            j = r.json()
            if j.get("status") == "success":
                info = {
                    "country": j.get("country") or "Public IP",
                    "city": j.get("city") or "Unknown City",
                    "lat": float(j.get("lat") or 0.0),
                    "lon": float(j.get("lon") or 0.0),
                    "isp": j.get("isp") or "External ISP",
                    "asn": (j.get("as") or "PUBLIC").split(" ")[0],
                    "is_public": True,
                }
                _GEO_CACHE[clean_ip] = info
                return info
    except Exception:
        pass

    _GEO_CACHE[clean_ip] = local_info
    return local_info


def _merge_csv_tokens(existing: str, new_val: str) -> str:
    tokens = [t.strip() for t in existing.split(",") if t.strip()]
    if new_val and new_val not in tokens:
        tokens.append(new_val)
    return ", ".join(tokens[-8:])


def upsert_ip_profile(
    ip: str,
    protocol: str,
    dst_port: int,
    user_agent: str,
    path: str,
    attack_label: str,
    action_taken: str,
    geo: Dict[str, Any],
    ts: str | None = None,
    conn: sqlite3.Connection | None = None,
) -> None:
    """Update aggregated per-IP telemetry profile in SQLite."""
    stamp = ts or now_iso()
    is_attack = 1 if attack_label != "NORMAL" else 0
    is_blocked = 1 if action_taken == "BLOCKED" else 0

    own_conn = conn is None
    db_conn = conn or sqlite3.connect(config.DB_PATH, timeout=30.0)
    try:
        row = db_conn.execute(
            "SELECT total_hits, attack_hits, blocked_hits, protocols, ports_seen FROM ip_profiles WHERE ip_address = ?",
            (ip,),
        ).fetchone()

        if row is None:
            total_hits = 1
            attack_hits = is_attack
            blocked_hits = is_blocked
            protocols = protocol
            ports_seen = str(dst_port)
            risk_score = min(100, (attack_hits * 35) + (blocked_hits * 20) + (15 if geo.get("is_public") else 0))
            conn_target = db_conn
            conn_target.execute(
                """
                INSERT INTO ip_profiles (
                    ip_address, first_seen, last_seen, total_hits, attack_hits, blocked_hits,
                    protocols, ports_seen, geo_country, geo_city, lat, lon, isp, asn,
                    last_user_agent, last_path, last_attack_type, risk_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ip,
                    stamp,
                    stamp,
                    total_hits,
                    attack_hits,
                    blocked_hits,
                    protocols,
                    ports_seen,
                    geo["country"],
                    geo["city"],
                    geo["lat"],
                    geo["lon"],
                    geo["isp"],
                    geo["asn"],
                    user_agent[:160],
                    path[:120],
                    attack_label,
                    risk_score,
                ),
            )
        else:
            total_hits = row[0] + 1
            attack_hits = row[1] + is_attack
            blocked_hits = row[2] + is_blocked
            protocols = _merge_csv_tokens(row[3], protocol)
            ports_seen = _merge_csv_tokens(row[4], str(dst_port))
            attack_ratio = attack_hits / max(1, total_hits)
            risk_score = min(100, int(attack_ratio * 65) + min(35, attack_hits * 10))
            db_conn.execute(
                """
                UPDATE ip_profiles
                SET last_seen = ?, total_hits = ?, attack_hits = ?, blocked_hits = ?,
                    protocols = ?, ports_seen = ?, geo_country = ?, geo_city = ?,
                    lat = ?, lon = ?, isp = ?, asn = ?,
                    last_user_agent = ?, last_path = ?, last_attack_type = ?, risk_score = ?
                WHERE ip_address = ?
                """,
                (
                    stamp,
                    total_hits,
                    attack_hits,
                    blocked_hits,
                    protocols,
                    ports_seen,
                    geo["country"],
                    geo["city"],
                    geo["lat"],
                    geo["lon"],
                    geo["isp"],
                    geo["asn"],
                    user_agent[:160],
                    path[:120],
                    attack_label,
                    risk_score,
                    ip,
                ),
            )
        if own_conn:
            db_conn.commit()
    finally:
        if own_conn:
            db_conn.close()


def record_traffic_and_ip(
    ip: str,
    method: str,
    path: str,
    payload: str,
    label: str,
    conf: float,
    source: str,
    action: str,
    code: int,
    protocol: str = "HTTP/TCP",
    src_port: int = 0,
    dst_port: int = 9000,
    user_agent: str = "",
    geo: Dict[str, Any] | None = None,
    latency_ms: float = 0.0,
) -> None:
    """Record a single traffic log row and update the aggregated IP profile in one transaction."""
    ts = now_iso()
    geo_info = geo or classify_ip_locally(ip)
    with sqlite3.connect(config.DB_PATH, timeout=30.0) as conn:
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute(
            """
            INSERT INTO traffic_logs (
                source_ip, method, path, payload, predicted_attack, confidence,
                detector_source, action_taken, status_code, created_at,
                protocol, src_port, dst_port, user_agent, geo_country, geo_city, isp, latency_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ip,
                method,
                path,
                payload[:300],
                label,
                conf,
                source,
                action,
                code,
                ts,
                protocol,
                src_port,
                dst_port,
                user_agent[:160],
                geo_info["country"],
                geo_info["city"],
                geo_info["isp"],
                round(latency_ms, 2),
            ),
        )
        upsert_ip_profile(
            ip=ip,
            protocol=protocol,
            dst_port=dst_port,
            user_agent=user_agent,
            path=path,
            attack_label=label,
            action_taken=action,
            geo=geo_info,
            ts=ts,
            conn=conn,
        )
        conn.commit()

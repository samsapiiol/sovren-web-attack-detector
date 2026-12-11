#!/usr/bin/env python3
"""
High-scale live verification script for Sovren Attack Detector (:8000 API & :9000 Target App).
Tests single-IP flood, /24 subnet rotating-IP flood, global multi-country IP surge (1,000-5,000 reqs),
and concurrent burst load-shedding using benign GET / requests with HTTP keep-alive connections.
"""

import argparse
import concurrent.futures
import http.client
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter

_THREAD_LOCAL = threading.local()

# Representative public IPs across 12 countries (matched by ip_intel.py & GeoIP)
MULTI_COUNTRY_IPS = [
    ("United States", "8.8.8."),
    ("United States (Linode)", "45.33.32."),
    ("India (Mumbai)", "49.36.10."),
    ("India (Bengaluru)", "103.21.244."),
    ("Germany", "185.220.100."),
    ("Netherlands", "91.108.4."),
    ("United Kingdom", "51.140.10."),
    ("Japan", "54.95.10."),
    ("Singapore", "13.228.10."),
    ("Brazil", "177.71.10."),
    ("France", "51.91.10."),
    ("Australia", "1.1.1."),
    ("Canada", "99.79.10."),
    ("South Korea", "211.233.10."),
]


def http_json(url: str, method: str = "GET", body: dict | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get_conn(host: str, port: int) -> http.client.HTTPConnection:
    conn = getattr(_THREAD_LOCAL, "conn", None)
    if conn is None:
        conn = http.client.HTTPConnection(host, port, timeout=10)
        _THREAD_LOCAL.conn = conn
    return conn


def hit_target(host: str, port: int, path: str, ip: str) -> str | int:
    for attempt in range(2):
        try:
            conn = _get_conn(host, port)
            conn.request("GET", path, headers={"X-Forwarded-For": ip, "Connection": "keep-alive"})
            resp = conn.getresponse()
            resp.read()
            return resp.status
        except (http.client.HTTPException, OSError, TimeoutError):
            _THREAD_LOCAL.conn = None
            if attempt == 1:
                return "TIMEOUT/ERR"
    return "TIMEOUT/ERR"


def run_batch(host: str, port: int, path: str, ips: list[str], workers: int) -> Counter:
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda ip: hit_target(host, port, path, ip), ips))
    return Counter(results)


def main() -> None:
    parser = argparse.ArgumentParser(description="High-scale verify DDoS shield on :8000 / :9000")
    parser.add_argument("--api", default="http://127.0.0.1:8000", help="Sovren API base URL")
    parser.add_argument("--target", default="http://127.0.0.1:9000", help="Target app base URL")
    parser.add_argument("--count", type=int, default=1000, help="High-scale flood request count (e.g. 1000 or 5000)")
    parser.add_argument("--concurrency", type=int, default=60, help="Concurrent worker threads")
    parser.add_argument("--keep", action="store_true", help="Keep blocked/surge state after test")
    args = parser.parse_args()

    parsed = urllib.parse.urlparse(args.target)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 9000
    path = parsed.path or "/"

    status = http_json(f"{args.api}/api/defense/status")
    policy = status["policy"]
    print(f"[INFO] Connected to {args.api} (target {host}:{port}). Shield active={policy['shield_active']}")

    if not policy["shield_active"]:
        print("[INFO] Activating Shield for verification...")
        http_json(f"{args.api}/api/shield/toggle", method="POST", body={})

    # 1. Single-IP flood check
    http_json(f"{args.api}/api/defense/reset-flood", method="POST", body={"clear_blocked": False})
    per_ip_limit = int(policy["ddos_max_requests"])
    s1 = Counter(hit_target(host, port, path, "198.51.100.10") for _ in range(per_ip_limit + 10))
    print(f"[1] Single-IP ({per_ip_limit} limit, sent {per_ip_limit + 10}): {dict(s1)}")

    # 2. /24 Subnet rotating-IP check
    http_json(f"{args.api}/api/defense/reset-flood", method="POST", body={"clear_blocked": False})
    subnet_limit = int(policy["subnet_max_requests"])
    s2 = Counter(
        hit_target(host, port, path, f"203.0.113.{10 + (i // 5)}")
        for i in range(subnet_limit + 15)
    )
    print(f"[2] /24 Subnet rotating IPs ({subnet_limit} limit, sent {subnet_limit + 15}): {dict(s2)}")

    # 3. High-scale Multi-Country Distributed Flood (1,000 to 5,000 requests across 14 global regions)
    http_json(f"{args.api}/api/defense/reset-flood", method="POST", body={"clear_blocked": False})
    t0 = time.perf_counter()
    multi_ips = []
    for i in range(args.count):
        _, prefix = MULTI_COUNTRY_IPS[i % len(MULTI_COUNTRY_IPS)]
        multi_ips.append(f"{prefix}{(i % 240) + 1}")
    s3 = run_batch(host, port, path, multi_ips, workers=args.concurrency)
    dt = time.perf_counter() - t0
    print(
        f"[3] Multi-Country Distributed Flood ({args.count} reqs @ {args.concurrency} workers in {dt:.2f}s): "
        f"{dict(s3)}"
    )

    # Read live server telemetry
    after = http_json(f"{args.api}/api/defense/status")["telemetry"]
    print(
        "[TELEMETRY] "
        f"dropped_total={after['dropped_flood_total']} "
        f"per_ip={after['dropped_per_ip']} "
        f"subnet={after['dropped_subnet']} "
        f"global_surge={after['dropped_global_surge']} "
        f"concurrency={after['dropped_concurrency']} "
        f"peak_concurrent={after['peak_concurrent']} "
        f"peak_window_hits={after['peak_window_hits']}"
    )

    if not args.keep:
        http_json(f"{args.api}/api/defense/reset-flood", method="POST", body={"clear_blocked": True})
        print("[CLEANUP] Reset flood windows and cleared test bans.")


if __name__ == "__main__":
    main()

# SOVREN SOC (Sovren Attack Detector)

An AI & Machine Learning-driven **Web Application Security Operations Center (SOC)** and **5-Layer Inspection Middleware (WAF)** built with **FastAPI**, **React + TypeScript**, **Tailwind CSS**, and **SQLite**.

![Sentinel SOC Overview Dashboard](docs/images/overview_dashboard.png)

---

## System Architecture

SOVREN SOC uses a **Dual-Plane Architecture** running inside a single asynchronous Python process so that high-volume DDoS floods on the protected storefront never lock out the SOC operator console:

| Plane | Port | Component | Responsibility |
| :--- | :--- | :--- | :--- |
| **Target Plane** | `:9000` | `backend/app/target_app.py` | **NovaWear** demo storefront (`/search`, `/login`, `/admin`, `/account`, `/files`, `/uploads`, `/upload`) protected inline by `sovren_shield_middleware`. |
| **SOC Control API** | `:8000` | `backend/app/main.py` | REST APIs, WebSocket `/ws/live`, ML training, Defense policies, 12-country GeoIP collector, and CSV/PDF audit exports. |
| **Sentinel SOC UI** | `:5173` | `frontend/` | 7-tab React + TypeScript dashboard (`Overview`, `Defense Control`, `Attack Lab`, `IP Collector`, `ML Model`, `Shield`, `Settings`). |

![Dual-Plane System Architecture](docs/images/architecture.png)

---

## Five-Layer Request Inspection Pipeline

Every HTTP request arriving at port `9000` passes through `sovren_shield_middleware` in strict order from nanosecond RAM checks to deep ML/AI inspection:

1. **Layer 1 — Surge & Emergency Lockdown Gate (Pre-Body):** Rejects untrusted traffic immediately with `HTTP 503` when `EMERGENCY_LOCKDOWN` or global surge lockdown is active.
2. **Layer 2 — O(1) In-Memory Blocklist Cache:** Checks `client_ip` against `_blocked_ips_cache` (Python `set`) and rejects banned IPs with `HTTP 403` without touching SQLite.
3. **Layer 3 — Concurrency Backpressure Shedder:** Caps `_in_flight_requests` against `MAX_CONCURRENT_REQUESTS` (`HTTP 503`) to prevent ASGI worker starvation.
4. **Layer 4 — Three-Tier Sliding-Window Rate Limiters:** Evaluates **Per-IP**, **`/24` Subnet** (catches rotating-IP floods), and **Global Distributed** windows (`HTTP 429`).
5. **Layer 5 — Deep Inspection, Auth Lockout & Per-Vector Enforcement:** Resolves GeoIP in `< 0.05 ms`, tracks `/login` & `/admin` brute-force bursts (`HTTP 429` lockout), and classifies payloads via offline heuristics + TF-IDF ML (or key-gated Gemini 2.5 Flash AI Mode).

![Five-Layer Request Inspection Pipeline](docs/images/pipeline.png)

---

## Attack Vectors & Safe Document Upload Portal

| Attack Class | Detection Mechanism | Shield OFF (Monitor Mode) | Shield ON (Active Enforcement) |
| :--- | :--- | :--- | :--- |
| **SQL Injection (`SQL_INJECTION`)** | Offline regex + TF-IDF | Logged as `DETECTED_UNBLOCKED` | Blocked `HTTP 403` + IP auto-banned |
| **Cross-Site Scripting (`XSS`)** | URL-decoded heuristics + ML | Logged as `DETECTED_UNBLOCKED` | Blocked `HTTP 403` |
| **Command Injection (`COMMAND_INJECTION`)** | Shell/PHP heuristics + ML | Logged as `DETECTED_UNBLOCKED` | Blocked `HTTP 403` |
| **Path Traversal (`PATH_TRAVERSAL`)** | Traversal heuristics + TF-IDF | Simulated leak response | Blocked `HTTP 403` |
| **Brute Force (`BRUTE_FORCE`)** | Sliding auth burst tracker | Logged as `DETECTED_UNBLOCKED` | `HTTP 429` temporary password lockout |
| **DDoS / Flood (`DDOS_FLOOD`)** | 3-Tier Windows + Concurrency | Sampled flood telemetry | `HTTP 429` / `HTTP 503` fast-path drop |
| **Malicious Script Upload (`.php`)** | In-memory `BytesParser` + heuristics | Simulated status (zero disk exec) | Blocked `HTTP 403` on `/upload` & `/uploads/*` |

### Defense Control, NovaWear Storefront & Upload Portal

![Defense & Attack Control Center](docs/images/defense_control.png)

![NovaWear Target Storefront](docs/images/novawear_storefront.png)

![NovaWear Document Upload & Safe Inspection Portal](docs/images/upload_portal.png)

---

## AI / ML Engine, GeoIP Telemetry & Benchmark Results

- **Offline 6-Class Classifier (`backend/app/ml/`):** Custom TF-IDF + Multinomial Naive Bayes trained on `189` labeled HTTP signatures (`NORMAL`, `SQL_INJECTION`, `BRUTE_FORCE`, `PATH_TRAVERSAL`, `XSS`, `COMMAND_INJECTION`), achieving **92.11% accuracy** and **93.07% macro F1**, paired with URL-decoded deterministic heuristics (`offline_heuristic:*`).
- **Strictly Key-Gated Gemini AI Mode:** Optional zero-shot inspection via Gemini 2.5 Flash, validated live against the Gemini API before activation.
- **Zero-Latency 12-Country GeoIP (`backend/app/ip_intel.py`):** 18-entry local CIDR prefix table (`< 0.05 ms` lookup) + dynamic `0–100` per-IP risk scoring.
- **High-Scale DDoS Benchmark:** Processed **5,200 multi-country requests in 2.564 seconds (~2,028 req/s)** with zero SQLite lock errors.

![ML Evaluation Metrics](docs/images/ml_metrics.png)

![12-Country GeoIP & Protocol Telemetry](docs/images/geoip_telemetry.png)

![High-Scale 5,200-Request DDoS Benchmark](docs/images/ddos_benchmark.png)

---

## Setup & Installation

### Prerequisites
- **Python 3.10+** (Ubuntu / WSL2 or Windows)
- **Node.js 18+** & **npm**

### 1. Configure Environment Variables
Copy `.env.example` to `.env` and adjust credentials if needed:
```bash
cp .env.example .env
```
Default `.env.example` keys:
- `SOVREN_API_PORT=8000`
- `TARGET_APP_PORT=9000`
- `SOVREN_MODE=ml` (`ml` or `ai`)
- `SOVREN_ADMIN_USER=admin` / `SOVREN_ADMIN_PASSWORD=rootkit333`
- `GEMINI_API_KEY=` *(optional; can also be configured in the UI Settings tab)*

### 2. Start the Backend (`:8000` SOC API + `:9000` Target App)

**On Ubuntu / WSL2 / Linux:**
```bash
bash scripts/setup_ubuntu.sh
bash scripts/start_backend.sh
```

**On Windows (PowerShell):**
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cd ..
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000
```

### 3. Start the Frontend (`:5173` Sentinel SOC UI)
```bash
cd frontend
npm install
npm run dev
```
Open:
- **Sentinel SOC Dashboard:** `http://localhost:5173`
- **NovaWear Target Storefront:** `http://localhost:9000`
- **Document Upload Portal:** `http://localhost:9000/uploads`

### 4. Run the Multi-Country Verification Stress Harness
```bash
python3 scripts/verify_live_defense.py --count 1000 --concurrency 40
```

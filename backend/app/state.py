import os
import sqlite3
from pathlib import Path
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parents[2]
load_dotenv(ROOT_DIR / ".env")


class Config:
    API_PORT: int = int(os.getenv("SOVREN_API_PORT", "8000"))
    TARGET_PORT: int = int(os.getenv("TARGET_APP_PORT", "9000"))
    DB_PATH: Path = ROOT_DIR / "backend" / "data" / "sovren.db"
    TARGET_DB_PATH: Path = ROOT_DIR / "backend" / "data" / "target_shop.db"

    # Strict mode: "ml" (offline trained ML) or "ai" (strict Gemini API — requires key)
    MODE: str = os.getenv("SOVREN_MODE", "ml")
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

    ADMIN_USER: str = os.getenv("SOVREN_ADMIN_USER", "admin")
    ADMIN_PASSWORD: str = os.getenv("SOVREN_ADMIN_PASSWORD", "rootkit333")

    SHIELD_ACTIVE: bool = False
    EMERGENCY_LOCKDOWN: bool = False
    AUTO_BLOCK_ENABLED: bool = True

    # Brute-Force & Credential Lockout
    PROTECT_BRUTE_FORCE: bool = True
    BRUTE_FORCE_THRESHOLD: int = 4
    BRUTE_FORCE_WINDOW_SEC: float = 15.0
    PASSWORD_LOCKOUT_SECONDS: float = 60.0

    # Multi-Layer DDoS & Flood Protection (Per-IP + /24 Subnet + Global Surge + Concurrency)
    DDOS_RATE_LIMIT_ENABLED: bool = True
    DDOS_MAX_REQUESTS: int = 25
    DDOS_WINDOW_SEC: float = 10.0
    SUBNET_RATE_LIMIT_ENABLED: bool = True
    SUBNET_MAX_REQUESTS: int = 45
    GLOBAL_DDOS_ENABLED: bool = True
    GLOBAL_MAX_REQUESTS: int = 80
    GLOBAL_WINDOW_SEC: float = 10.0
    SURGE_LOCKDOWN_SECONDS: float = 30.0
    MAX_CONCURRENT_REQUESTS: int = 30

    # Per-Attack-Vector Shield Controls
    PROTECT_SQLI: bool = True
    PROTECT_PATH_TRAVERSAL: bool = True
    PROTECT_XSS_CMDI: bool = True

    GEOIP_ENRICHMENT_ENABLED: bool = True


config = Config()


def init_databases() -> None:
    config.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    # WSL2 /mnt/c (9p DrvFs) does not reliably support SQLite WAL -shm mmap across processes; use TRUNCATE there
    jmode = "TRUNCATE" if str(config.DB_PATH).startswith("/mnt/") else "WAL"
    with sqlite3.connect(config.DB_PATH, timeout=30.0) as conn:
        conn.execute(f"PRAGMA journal_mode={jmode};")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS traffic_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                payload TEXT NOT NULL,
                predicted_attack TEXT NOT NULL,
                confidence REAL NOT NULL,
                detector_source TEXT NOT NULL,
                action_taken TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip_address TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                blocked_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS trusted_ips (
                ip_address TEXT PRIMARY KEY,
                note TEXT NOT NULL DEFAULT '',
                added_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ip_profiles (
                ip_address TEXT PRIMARY KEY,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                total_hits INTEGER NOT NULL DEFAULT 0,
                attack_hits INTEGER NOT NULL DEFAULT 0,
                blocked_hits INTEGER NOT NULL DEFAULT 0,
                protocols TEXT NOT NULL DEFAULT 'TCP',
                ports_seen TEXT NOT NULL DEFAULT '9000',
                geo_country TEXT NOT NULL DEFAULT 'Local / Private',
                geo_city TEXT NOT NULL DEFAULT 'Loopback / LAN',
                lat REAL NOT NULL DEFAULT 0.0,
                lon REAL NOT NULL DEFAULT 0.0,
                isp TEXT NOT NULL DEFAULT 'Local Network',
                asn TEXT NOT NULL DEFAULT 'PRIVATE',
                last_user_agent TEXT NOT NULL DEFAULT '',
                last_path TEXT NOT NULL DEFAULT '/',
                last_attack_type TEXT NOT NULL DEFAULT 'NORMAL',
                risk_score INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        # Safely migrate existing traffic_logs table with telemetry columns
        existing_cols = {
            r[1] for r in conn.execute("PRAGMA table_info(traffic_logs)").fetchall()
        }
        migrations = [
            ("protocol", "TEXT NOT NULL DEFAULT 'HTTP/TCP'"),
            ("src_port", "INTEGER NOT NULL DEFAULT 0"),
            ("dst_port", "INTEGER NOT NULL DEFAULT 9000"),
            ("user_agent", "TEXT NOT NULL DEFAULT ''"),
            ("geo_country", "TEXT NOT NULL DEFAULT 'Local / Private'"),
            ("geo_city", "TEXT NOT NULL DEFAULT 'Loopback / LAN'"),
            ("isp", "TEXT NOT NULL DEFAULT 'Local Network'"),
            ("latency_ms", "REAL NOT NULL DEFAULT 0.0"),
        ]
        for col, col_def in migrations:
            if col not in existing_cols:
                conn.execute(f"ALTER TABLE traffic_logs ADD COLUMN {col} {col_def}")
        conn.commit()

    # Seed realistic Target Web App database (products + demo users)
    with sqlite3.connect(config.TARGET_DB_PATH) as tconn:
        tconn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL,
                email TEXT NOT NULL,
                full_name TEXT NOT NULL,
                age INTEGER NOT NULL,
                address TEXT NOT NULL,
                bank_name TEXT NOT NULL,
                bank_account TEXT NOT NULL,
                avatar_url TEXT NOT NULL,
                mobile TEXT NOT NULL DEFAULT '+1 (415) 555-0194'
            );
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                price REAL NOT NULL,
                image_url TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS uploaded_documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                extension TEXT NOT NULL,
                content_type TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                inspection_status TEXT NOT NULL,
                uploaded_at TEXT NOT NULL
            );
            """
        )
        user_cols = {r[1] for r in tconn.execute("PRAGMA table_info(users)").fetchall()}
        if "mobile" not in user_cols:
            tconn.execute("ALTER TABLE users ADD COLUMN mobile TEXT NOT NULL DEFAULT '+1 (415) 555-0194'")
            tconn.execute("UPDATE users SET mobile = '+1 (206) 555-0148' WHERE username = 'admin'")
            tconn.execute("UPDATE users SET mobile = '+1 (415) 555-0194' WHERE username = 'alice'")
            tconn.execute("UPDATE users SET mobile = '+1 (512) 555-0173' WHERE username = 'bob'")
            tconn.commit()
        if tconn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            tconn.executemany(
                """
                INSERT INTO users (
                    username, password, role, email, full_name, age, address, bank_name, bank_account, avatar_url, mobile
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        "admin",
                        "Sup3rS3cr3t!",
                        "administrator",
                        "admin@novawear.local",
                        "Elena Vance",
                        31,
                        "742 Evergreen Terrace, Seattle, WA",
                        "NovaTrust Bank",
                        "ACCT-8841-9920 (Demo)",
                        "https://i.pravatar.cc/200?img=47",
                        "+1 (206) 555-0148",
                    ),
                    (
                        "alice",
                        "alice2026",
                        "customer",
                        "alice@novawear.local",
                        "Alice Mercer",
                        25,
                        "214 Market Street, Apt 4B, San Francisco, CA",
                        "Pacific Demo Bank",
                        "ACCT-4092-1184 (Demo)",
                        "/product-img/avatar_alice.jpg",
                        "+1 (415) 555-0194",
                    ),
                    (
                        "bob",
                        "bobpass99",
                        "customer",
                        "bob@novawear.local",
                        "Bob Carter",
                        29,
                        "88 Pinecrest Ave, Austin, TX",
                        "LoneStar Demo Bank",
                        "ACCT-7731-5502 (Demo)",
                        "https://i.pravatar.cc/200?img=12",
                        "+1 (512) 555-0173",
                    ),
                ],
            )
            tconn.executemany(
                "INSERT INTO products (name, category, price, image_url) VALUES (?, ?, ?, ?)",
                [
                    ("Amber Fleece Hoodie", "hoodies", 68.0, "/product-img/prod1.jpg"),
                    ("Blush Studio Hoodie", "hoodies", 64.0, "/product-img/prod2.jpg"),
                    ("Slate Oxford Shirt", "shirts", 52.0, "/product-img/prod3.jpg"),
                    ("Coral Knit Crewneck", "knitwear", 58.0, "/product-img/prod4.jpg"),
                    ("Indigo Denim Jacket", "outerwear", 94.0, "/product-img/prod5.jpg"),
                    ("Oatmeal Cashmere Polo", "knitwear", 76.0, "/product-img/prod6.jpg"),
                ],
            )
        tconn.commit()

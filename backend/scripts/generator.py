"""Live simulated traffic generator supporting web_access and linux_auth formats."""

from __future__ import annotations

import argparse
import random
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Tuple

import httpx


NORMAL_PUBLIC_IPS: List[str] = [
    "104.21.45.12",
    "172.67.188.34",
    "151.101.1.69",
    "13.107.42.14",
    "54.239.28.85",
    "35.186.224.25",
    "18.160.10.44",
]
INTERNAL_IPS: List[str] = ["192.168.1.25", "10.0.4.18"]
BUSY_INNOCENT_IP = "45.77.10.20"
UNLISTED_BRUTE_IP = "91.108.56.100"
RETRO_HUNT_SLEEPER_IP = "198.51.100.88"

NORMAL_PATHS = ["/home", "/products", "/pricing", "/docs", "/api/status", "/assets/logo.png"]
BUSY_PATHS = ["/products", "/catalog", "/api/items", "/docs", "/assets/app.js"]


def _fmt_web(ip: str, ts: datetime, method: str, path: str, status: int, user: str = "-") -> str:
    # Mix timezones (+0530 and +0000) to prove UTC normalization
    tz_offset = timezone(timedelta(hours=5, minutes=30)) if random.random() < 0.5 else timezone.utc
    local_dt = ts.astimezone(tz_offset)
    ts_str = local_dt.strftime("%d/%b/%Y:%H:%M:%S %z")
    size = random.randint(256, 4096)
    return f'{ip} - {user} [{ts_str}] "{method} {path} HTTP/1.1" {status} {size}'


def _fmt_sshd(ip: str, ts: datetime, outcome: str, user: str) -> str:
    tz_offset = timezone(timedelta(hours=5, minutes=30)) if random.random() < 0.5 else timezone.utc
    local_dt = ts.astimezone(tz_offset)
    ts_str = local_dt.isoformat(timespec="seconds")
    pid = random.randint(2000, 9999)
    port = random.randint(41000, 64000)
    prefix = "Failed password for invalid user" if outcome == "Failed" else "Accepted password for"
    return f"{ts_str} prod-auth-01 sshd[{pid}]: {prefix} {user} from {ip} port {port} ssh2"


def build_demo_timeline(bad_ip: str, start_ts: datetime) -> List[List[Tuple[str, str]]]:
    """Build an ordered sequence of mini-batches telling the complete Signal-from-Noise story."""
    batches: List[List[Tuple[str, str]]] = []
    sim_t = start_ts

    def next_t(seconds: int = 8) -> datetime:
        nonlocal sim_t
        sim_t = sim_t + timedelta(seconds=seconds)
        return sim_t

    # Phase 1 (Ticks 1..4): Baseline normal traffic + busy innocent IP + sleeper IP + 2 malformed lines
    for tick in range(4):
        chunk: List[Tuple[str, str]] = []
        for ip in random.sample(NORMAL_PUBLIC_IPS, 3):
            chunk.append(("nginx", _fmt_web(ip, next_t(4), "GET", random.choice(NORMAL_PATHS), 200)))
        for _ in range(3):
            chunk.append(("nginx", _fmt_web(BUSY_INNOCENT_IP, next_t(3), "GET", random.choice(BUSY_PATHS), 200)))
        chunk.append(("nginx", _fmt_web(random.choice(INTERNAL_IPS), next_t(3), "GET", "/internal/health", 200)))
        if tick == 1:
            chunk.append(("nginx", _fmt_web(RETRO_HUNT_SLEEPER_IP, next_t(3), "GET", "/api/export", 200)))
            chunk.append(("nginx", '999.1.1.1 - - [30/Nov/2026:12:00:00 +0000] "GET /home HTTP/1.1" 200 120'))
        if tick == 2:
            chunk.append(("unknown", "MALFORMED_SYSLOG_LINE_WITHOUT_VALID_HEADER ###"))
        batches.append(chunk)

    # Phase 2 (Ticks 5..7): Planted Feodo bad IP appears quietly (watch note) + unlisted brute force begins
    for tick in range(3):
        chunk = []
        for ip in random.sample(NORMAL_PUBLIC_IPS, 2):
            chunk.append(("nginx", _fmt_web(ip, next_t(5), "GET", random.choice(NORMAL_PATHS), 200)))
        for _ in range(3):
            chunk.append(("nginx", _fmt_web(BUSY_INNOCENT_IP, next_t(3), "GET", random.choice(BUSY_PATHS), 200)))
        if tick == 0:
            # First sight of known bad IP -> only routine GET -> triggers Watch Note (Medium 45), not Critical yet
            chunk.append(("nginx", _fmt_web(bad_ip, next_t(5), "GET", "/home", 200)))
        for _ in range(random.randint(2, 3)):
            chunk.append(
                ("sshd", _fmt_sshd(UNLISTED_BRUTE_IP, next_t(6), "Failed", random.choice(["admin", "root", "ubuntu", "deploy"])))
            )
        batches.append(chunk)

    # Phase 3 (Ticks 8..9): Escalation! Unlisted brute force succeeds; Feodo bad IP hits a sensitive path
    batches.append(
        [
            ("nginx", _fmt_web(BUSY_INNOCENT_IP, next_t(4), "GET", "/products", 200)),
            ("sshd", _fmt_sshd(UNLISTED_BRUTE_IP, next_t(6), "Accepted", random.choice(["ops", "admin"]))),
            ("nginx", _fmt_web(RETRO_HUNT_SLEEPER_IP, next_t(4), "GET", "/api/reports", 200)),
        ]
    )
    batches.append(
        [
            ("nginx", _fmt_web(bad_ip, next_t(5), "GET", random.choice(["/admin/login", "/wp-admin", "/.env"]), 200, user="admin")),
            ("nginx", _fmt_web(NORMAL_PUBLIC_IPS[0], next_t(5), "GET", "/home", 200)),
            ("nginx", _fmt_web(BUSY_INNOCENT_IP, next_t(4), "GET", "/catalog", 200)),
        ]
    )
    return batches


def run_generator(
    api_base: str,
    interval_seconds: float,
    burst: bool,
    continuous: bool,
) -> None:
    """Stream simulated logs into the FastAPI /ingest endpoint."""
    with httpx.Client(base_url=api_base, timeout=10.0) as client:
        threats_resp = client.get("/threats")
        threats_resp.raise_for_status()
        all_threats = threats_resp.json().get("threats", [])
        feodo_ips = [
            t["indicator"]
            for t in all_threats
            if "Feodo" in t.get("source", "") and t["indicator"] != RETRO_HUNT_SLEEPER_IP
        ]
        fallback_ips = [
            t["indicator"] for t in all_threats if t["indicator"] != RETRO_HUNT_SLEEPER_IP
        ]
        pool = feodo_ips or fallback_ips
        bad_ip = random.choice(pool) if pool else "162.243.103.246"
        print(f"[Generator] Using real Feodo bad IP from backend threat table: {bad_ip}")
        print(f"[Generator] Unlisted brute-force IP: {UNLISTED_BRUTE_IP}")
        print(f"[Generator] Innocent busy IP: {BUSY_INNOCENT_IP}")
        print(f"[Generator] Retro-hunt sleeper IP: {RETRO_HUNT_SLEEPER_IP}")

        start_ts = datetime.now(timezone.utc) - timedelta(minutes=8)
        timeline = build_demo_timeline(bad_ip, start_ts)

        for idx, chunk in enumerate(timeline, start=1):
            payload = {"items": [{"source": src, "raw_text": txt} for src, txt in chunk]}
            resp = client.post("/ingest", json=payload)
            resp.raise_for_status()
            data = resp.json()
            print(
                f"[Generator] Chunk {idx}/{len(timeline)} sent ({data['accepted']} lines, "
                f"IDs {data['first_line_id']}..{data['last_line_id']})"
            )
            if not burst:
                time.sleep(interval_seconds)

        if burst:
            client.post("/seal")
            client.post("/detect")
            print("[Generator] Burst demo timeline complete, sealed, and detected.")
            return

        if continuous:
            print("[Generator] Entering steady background traffic mode (Ctrl+C to stop)...")
            sim_t = datetime.now(timezone.utc)
            while True:
                sim_t += timedelta(seconds=10)
                chunk = [
                    {"source": "nginx", "raw_text": _fmt_web(random.choice(NORMAL_PUBLIC_IPS), sim_t, "GET", random.choice(NORMAL_PATHS), 200)},
                    {"source": "nginx", "raw_text": _fmt_web(BUSY_INNOCENT_IP, sim_t + timedelta(seconds=2), "GET", random.choice(BUSY_PATHS), 200)},
                ]
                try:
                    client.post("/ingest", json={"items": chunk})
                except Exception as exc:
                    print(f"[Generator] Warning: {exc}")
                time.sleep(max(interval_seconds, 1.5))


def main() -> None:
    parser = argparse.ArgumentParser(description="CyberLog live log traffic generator")
    parser.add_argument("--api", default="http://127.0.0.1:8000", help="Backend API base URL")
    parser.add_argument("--interval", type=float, default=1.2, help="Seconds between chunks")
    parser.add_argument("--burst", action="store_true", help="Send full demo timeline rapidly")
    parser.add_argument("--once", action="store_true", help="Stop after initial timeline without steady loop")
    args = parser.parse_args()
    run_generator(
        api_base=args.api,
        interval_seconds=args.interval,
        burst=args.burst,
        continuous=not args.once,
    )


if __name__ == "__main__":
    main()

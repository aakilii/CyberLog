"""End-to-end tests for ingestion, Drain3 parsing, scoring ladder, retro-hunt, and reporting."""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings, settings
from app.detector import fact_check_ai_summary
from app.main import create_app
from scripts.generator import (
    BUSY_INNOCENT_IP,
    RETRO_HUNT_SLEEPER_IP,
    UNLISTED_BRUTE_IP,
    build_demo_timeline,
)


def _setup_test_app(tmp_path: Path):
    cfg = Settings(backend_root=tmp_path)
    cfg.ensure_directories()
    shutil.copy(settings.feodo_cache_path, cfg.feodo_cache_path)
    return create_app(cfg)


def test_full_end_to_end_demo_flow_repeated_three_times(tmp_path: Path) -> None:
    app = _setup_test_app(tmp_path)
    with TestClient(app) as client:
        for run_idx in range(3):
            assert client.post("/simulate/reset").status_code == 200

            threats = client.get("/threats").json()["threats"]
            assert len(threats) >= 1
            bad_ip = threats[0]["indicator"]

            timeline = build_demo_timeline(bad_ip, datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc))
            for chunk in timeline:
                payload = {"items": [{"source": s, "raw_text": t} for s, t in chunk]}
                resp = client.post("/ingest", json=payload)
                assert resp.status_code == 200

            client.post("/seal")
            det_res = client.post("/detect")
            assert det_res.status_code == 200

            # Verify ranked alerts behavior
            alerts_resp = client.get("/alerts").json()
            by_ip = {a["ip"]: a for a in alerts_resp["alerts"]}

            # 1. Real Feodo bad IP with /admin/login hit is CRITICAL
            assert by_ip[bad_ip]["level"] == "critical"
            assert by_ip[bad_ip]["score"] >= 80
            assert by_ip[bad_ip]["on_bad_list"] is True

            # 2. Unlisted brute force + follow-up success is HIGH or CRITICAL (not Low)
            assert by_ip[UNLISTED_BRUTE_IP]["level"] in ("high", "critical")
            assert by_ip[UNLISTED_BRUTE_IP]["score"] >= 70
            assert any(m["id"] == "T1110" for m in by_ip[UNLISTED_BRUTE_IP]["mitre_techniques"])
            assert any(m["id"] == "T1078" for m in by_ip[UNLISTED_BRUTE_IP]["mitre_techniques"])

            # 3. Busy innocent IP stays LOW (no false alarm)
            assert by_ip[BUSY_INNOCENT_IP]["level"] == "low"
            assert by_ip[BUSY_INNOCENT_IP]["score"] < 30

            # 4. Private IPs (192.168.x.x / 10.x.x.x) excluded from public risk alerts
            assert "192.168.1.25" not in by_ip

            # 5. Deliberately broken lines preserved with parse_ok=False
            failures = client.get("/parse-failures").json()["failures"]
            assert len(failures) >= 2

            # 6. Retro-hunt catches sleeper IP in past logs
            assert by_ip[RETRO_HUNT_SLEEPER_IP]["level"] == "low"
            rh = client.post(
                "/threats/retro-hunt",
                json={"ip": RETRO_HUNT_SLEEPER_IP, "source": "Test Retro Feed"},
            ).json()
            assert rh["matched_ip_alert"]["level"] == "medium"
            assert rh["matched_ip_alert"]["score"] >= 45

            # 7. 1-click evidence & Merkle proof works
            ev = client.get(f"/alerts/{bad_ip}/evidence").json()
            assert len(ev["events"]) >= 2
            assert ev["merkle_proof"]["status"] == "sealed"

            # 8. Integrity Verify -> Move 1 -> Move 2 -> Report
            assert client.post("/verify").json()["status"] == "OK"
            m1 = client.post("/simulate/tamper-move-1").json()
            v1 = client.post("/verify").json()
            assert v1["status"] == "TAMPERED"
            assert any(i["line_id"] == m1["line_id"] for i in v1["issues"])

            m2 = client.post("/simulate/tamper-move-2").json()
            v2 = client.post("/verify").json()
            assert v2["status"] == "TAMPERED"
            assert any(i["check"] == "second_copy_mismatch" and i["batch_id"] == m2["batch_id"] for i in v2["issues"])

            report = client.get("/report").json()
            assert "CyberLog Actionable Intelligence Report" in report["markdown"]
            assert len(report["recent_custody"]) >= 2
            assert run_idx >= 0


def test_grok_fact_check_blocks_hallucinations() -> None:
    facts = '{"ip": "162.243.103.246", "score": 80}'
    assert fact_check_ai_summary("Block 162.243.103.246 immediately (score 80).", facts) is True
    assert fact_check_ai_summary("Block 8.8.8.8 immediately (score 80).", facts) is False
    assert fact_check_ai_summary("Block 162.243.103.246 immediately (score 99).", facts) is False

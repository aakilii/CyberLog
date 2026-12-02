"""FastAPI application wiring Ingestion, Storage 1/2/3, Detector, Verifier, and Reporting."""

from __future__ import annotations

import asyncio
import sqlite3
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from app.config import MITRE_TECHNIQUES, Settings, settings
from app.detector import DetectionCycleSummary, DetectorEngine
from app.integrity import IntegrityManager, VerificationReport
from app.parser import LogParser
from app.threat_intel import ThreatIntelManager


class RawLineItem(BaseModel):
    """One incoming raw log line from a sender or generator."""

    source: str = "system"
    raw_text: str = Field(min_length=1)


class IngestBatchRequest(BaseModel):
    """Payload accepted by POST /ingest."""

    items: List[RawLineItem] = Field(min_length=1, max_length=500)


class RawTextUploadRequest(BaseModel):
    """Payload for uploading raw multiline log files or pasted log snippets."""

    source: str = "uploaded_log"
    content: str = Field(min_length=1)


class RetroHuntRequest(BaseModel):
    """Payload for adding a new bad IP live and hunting historical logs."""

    ip: str
    source: str = "Retro-Hunt Analyst Feed"
    notes: str = "Added live during investigation to hunt past logs"


class CyberLogRuntime:
    """Holds all coordinated backend managers for the running FastAPI instance."""

    def __init__(self, cfg: Settings = settings) -> None:
        self.cfg = cfg
        self.integrity = IntegrityManager(cfg)
        self.parser = LogParser(cfg)
        self.threat_intel = ThreatIntelManager(cfg)
        self.detector = DetectorEngine(self.threat_intel, cfg)
        self.last_verification: Optional[VerificationReport] = None
        self._last_auto_verify_ts: float = 0.0


def create_app(cfg: Settings = settings) -> FastAPI:
    """Create and configure the FastAPI backend instance."""
    runtime = CyberLogRuntime(cfg)

    async def _background_worker() -> None:
        loop = asyncio.get_running_loop()
        while True:
            await asyncio.sleep(1.0)
            try:
                await asyncio.to_thread(runtime.integrity.seal_if_due, False, "auto_sealer")
                await asyncio.to_thread(runtime.detector.run_detection, False)
                now_mono = loop.time()
                if now_mono - runtime._last_auto_verify_ts >= 20.0:
                    counts = await asyncio.to_thread(runtime.integrity.get_counts)
                    if counts["sealed_batches"] > 0:
                        runtime.last_verification = await asyncio.to_thread(
                            runtime.integrity.verify_all, "auto_verifier"
                        )
                    runtime._last_auto_verify_ts = now_mono
            except Exception:
                # Keep background loop alive cleanly during transient contention
                pass

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await asyncio.to_thread(runtime.threat_intel.load_feodo_feed, True)
        counts = await asyncio.to_thread(runtime.integrity.get_counts)
        if counts["sealed_batches"] > 0:
            runtime.last_verification = await asyncio.to_thread(
                runtime.integrity.verify_all, "startup_verifier"
            )
        worker_task = asyncio.create_task(_background_worker())
        try:
            yield
        finally:
            worker_task.cancel()
            with suppress(asyncio.CancelledError):
                await worker_task

    app = FastAPI(title=cfg.app_name, version="1.0.0", lifespan=lifespan)
    app.state.runtime = runtime
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {"status": "ok", "app": cfg.app_name}

    @app.post("/ingest")
    def ingest_logs(payload: IngestBatchRequest) -> Dict[str, Any]:
        raw_pairs = [(item.source, item.raw_text) for item in payload.items]
        ingested = runtime.integrity.ingest_raw_lines(raw_pairs, actor="ingest_api")
        parse_inputs = [
            (res.line_id, res.received_at, raw_pairs[idx][1])
            for idx, res in enumerate(ingested)
        ]
        parsed = runtime.parser.parse_and_store_batch(parse_inputs)
        return {
            "accepted": len(ingested),
            "first_line_id": ingested[0].line_id,
            "last_line_id": ingested[-1].line_id,
            "parse_failures": sum(1 for p in parsed if not p.parse_ok),
        }

    @app.post("/ingest/raw-text")
    def ingest_raw_text_upload(payload: RawTextUploadRequest) -> Dict[str, Any]:
        lines = [ln for ln in payload.content.splitlines() if ln.strip()]
        if not lines:
            raise HTTPException(status_code=400, detail="Uploaded text contains no log lines.")
        raw_pairs = [(payload.source, ln) for ln in lines[:2000]]
        ingested = runtime.integrity.ingest_raw_lines(raw_pairs, actor="file_upload")
        parse_inputs = [
            (res.line_id, res.received_at, raw_pairs[idx][1])
            for idx, res in enumerate(ingested)
        ]
        parsed = runtime.parser.parse_and_store_batch(parse_inputs)
        runtime.detector.run_detection(full_rescan=False)
        return {
            "accepted": len(ingested),
            "first_line_id": ingested[0].line_id,
            "last_line_id": ingested[-1].line_id,
            "parse_failures": sum(1 for p in parsed if not p.parse_ok),
        }

    @app.post("/detect", response_model=DetectionCycleSummary)
    def run_detector_now(full_rescan: bool = False) -> DetectionCycleSummary:
        return runtime.detector.run_detection(full_rescan=full_rescan)

    @app.post("/seal")
    def seal_open_batch() -> Dict[str, int]:
        sealed = runtime.integrity.seal_if_due(force=True, actor="manual_seal")
        return {"batches_sealed": sealed}

    @app.post("/verify", response_model=VerificationReport)
    def verify_integrity() -> VerificationReport:
        report = runtime.integrity.verify_all(actor="analyst_verify_btn")
        runtime.last_verification = report
        return report

    @app.post("/simulate/tamper-move-1")
    def simulate_move_1() -> Dict[str, Any]:
        try:
            res = runtime.integrity.simulate_tamper_move_1()
            return res.model_dump()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/simulate/tamper-move-2")
    def simulate_move_2() -> Dict[str, Any]:
        try:
            res = runtime.integrity.simulate_tamper_move_2()
            return res.model_dump()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/simulate/reset")
    def reset_demo() -> Dict[str, str]:
        runtime.integrity.reset_storage()
        runtime.parser.reset_storage()
        runtime.detector.reset_storage()
        runtime.threat_intel.reset_to_cached_feed()
        runtime.last_verification = None
        return {"status": "reset_complete"}

    @app.get("/alerts")
    def get_alerts() -> Dict[str, Any]:
        alerts = runtime.detector.get_ranked_alerts()
        brief, brief_source = runtime.detector.maybe_polish_with_grok(alerts)
        return {
            "alerts": [a.model_dump() for a in alerts],
            "watch_notes": runtime.detector.get_watch_notes(),
            "executive_brief": brief,
            "brief_source": brief_source,
        }

    @app.get("/alerts/{ip}/evidence")
    def get_ip_evidence(ip: str) -> Dict[str, Any]:
        alerts = {a.ip: a for a in runtime.detector.get_ranked_alerts()}
        alert = alerts.get(ip)
        if alert is None:
            raise HTTPException(status_code=404, detail=f"No scored events found for IP {ip}.")

        with sqlite3.connect(str(cfg.events_db_path), timeout=10.0) as conn:
            conn.row_factory = sqlite3.Row
            events = conn.execute(
                """
                SELECT e.event_id, e.line_id, e.log_time_utc, e.log_type, e.template_id,
                       COALESCE(t.template_text, '') AS template_text,
                       e.user_name, e.action, e.request_path, e.status_code
                FROM log_events e
                LEFT JOIN templates t ON e.template_id = t.template_id
                WHERE e.ip = ?
                ORDER BY e.log_time_utc DESC, e.line_id DESC
                LIMIT 30
                """,
                (ip,),
            ).fetchall()

        line_ids = [int(e["line_id"]) for e in events]
        raw_map = runtime.integrity.get_raw_lines_by_ids(line_ids)
        cop_bundle = runtime.integrity.get_evidence_custody_for_lines(line_ids)

        sample_proof = None
        for lid in line_ids:
            proof = runtime.integrity.get_line_proof(lid)
            if proof and proof.get("status") == "sealed":
                sample_proof = proof
                break
        if sample_proof is None and line_ids:
            sample_proof = runtime.integrity.get_line_proof(line_ids[0])

        evidence_rows = []
        for ev in events:
            lid = int(ev["line_id"])
            raw_rec = raw_map.get(lid, {})
            evidence_rows.append(
                {
                    **dict(ev),
                    "raw_text": raw_rec.get("raw_text", "[MISSING FROM RAW LOGS]"),
                }
            )

        return {
            "alert": alert.model_dump(),
            "events": evidence_rows,
            "merkle_proof": sample_proof,
            "line_integrity": cop_bundle["lines"],
            "custody_records": cop_bundle["custody_records"],
        }

    @app.get("/threats")
    def get_threats() -> Dict[str, Any]:
        all_threats = runtime.threat_intel.get_all_threats()
        return {
            "status": runtime.threat_intel.get_status().model_dump(),
            "threats": all_threats[:200],
            "total_threats": len(all_threats),
            "kev_latest": runtime.threat_intel.get_latest_kev(),
        }

    @app.get("/threat-matrix")
    def get_threat_matrix() -> Dict[str, Any]:
        all_threats = runtime.threat_intel.get_all_threats()
        alerts = runtime.detector.get_ranked_alerts()
        alerts_by_ip = {a.ip: a for a in alerts}

        ip_matrix: List[Dict[str, Any]] = []
        for t in all_threats:
            ind = t["indicator"]
            matched = alerts_by_ip.get(ind)
            ip_matrix.append(
                {
                    "ip": ind,
                    "source": t["source"],
                    "in_our_logs": "Yes" if matched else "No",
                    "events_seen": matched.total_events if matched else 0,
                    "status": matched.level.upper() if matched else "Not Observed",
                    "score": matched.score if matched else 0,
                }
            )
        ip_matrix.sort(key=lambda r: (0 if r["in_our_logs"] == "Yes" else 1, -r["score"]))

        unlisted_flagged = [
            {
                "ip": a.ip,
                "status": a.level.upper(),
                "score": a.score,
                "events_seen": a.total_events,
                "fails_5m": a.max_fails_5m,
                "reason": a.summary_sentence,
            }
            for a in alerts
            if not a.on_bad_list and a.score >= 30
        ]

        mitre_matrix: List[Dict[str, Any]] = []
        for tech in MITRE_TECHNIQUES.values():
            matching_ips = [
                a.ip
                for a in alerts
                if any(m["id"] == tech.technique_id for m in a.mitre_techniques)
            ]
            mitre_matrix.append(
                {
                    "mitre_id": tech.technique_id,
                    "attack_name": tech.name,
                    "tactic": tech.tactic,
                    "happening_in_logs": "Yes" if matching_ips else "No",
                    "triggered_by_ips": ", ".join(matching_ips) if matching_ips else "-",
                    "plain_meaning": tech.summary,
                }
            )

        return {
            "ip_matrix": ip_matrix[:150],
            "total_threat_ips": len(all_threats),
            "matched_threat_count": sum(1 for r in ip_matrix if r["in_our_logs"] == "Yes"),
            "unlisted_flagged": unlisted_flagged,
            "mitre_matrix": mitre_matrix,
        }

    @app.post("/threats/retro-hunt")
    def run_retro_hunt(payload: RetroHuntRequest) -> Dict[str, Any]:
        try:
            threat = runtime.threat_intel.add_indicator(
                payload.ip, source=payload.source, notes=payload.notes
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        summary = runtime.detector.run_detection(full_rescan=True)
        matched = next(
            (a.model_dump() for a in runtime.detector.get_ranked_alerts() if a.ip == threat.indicator),
            None,
        )
        return {
            "added_threat": threat.model_dump(),
            "detection_summary": summary.model_dump(),
            "matched_ip_alert": matched,
        }

    @app.get("/custody")
    def get_custody(limit: int = 20) -> Dict[str, Any]:
        return {
            "custody_log": runtime.integrity.get_custody_log(limit=limit),
            "batches": runtime.integrity.get_batches(limit=limit),
        }

    @app.get("/parse-failures")
    def get_parse_failures() -> Dict[str, Any]:
        return {
            "failures": runtime.parser.get_parse_failures(limit=25),
            "templates": runtime.parser.get_templates(limit=30),
        }

    @app.get("/logs/recent")
    def get_recent_logs(limit: int = 40) -> Dict[str, Any]:
        safe_limit = max(1, min(limit, 200))
        with sqlite3.connect(str(cfg.events_db_path), timeout=10.0) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """
                SELECT line_id, received_at, log_time_utc, log_type, ip, action, parse_ok, error_reason
                FROM log_events
                ORDER BY line_id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        line_ids = [int(r["line_id"]) for r in rows]
        raw_map = runtime.integrity.get_raw_lines_by_ids(line_ids)
        logs = []
        for r in rows:
            lid = int(r["line_id"])
            rec = raw_map.get(lid, {})
            logs.append(
                {
                    "line_id": lid,
                    "log_time_utc": r["log_time_utc"],
                    "source": rec.get("source", r["log_type"]),
                    "format": r["log_type"],
                    "ip": r["ip"] or "-",
                    "action": r["action"],
                    "status": "OK" if r["parse_ok"] else f"Failed ({r['error_reason']})",
                    "raw_text": rec.get("raw_text", ""),
                }
            )
        return {"logs": logs}

    @app.get("/stats")
    def get_stats() -> Dict[str, Any]:
        integrity_counts = runtime.integrity.get_counts()
        event_stats = runtime.parser.get_event_stats()
        threat_status = runtime.threat_intel.get_status()
        alerts = runtime.detector.get_ranked_alerts()
        return {
            "integrity": integrity_counts,
            "events": event_stats,
            "threats": threat_status.model_dump(),
            "alerts_by_level": {
                "critical": sum(1 for a in alerts if a.level == "critical"),
                "high": sum(1 for a in alerts if a.level == "high"),
                "medium": sum(1 for a in alerts if a.level == "medium"),
                "low": sum(1 for a in alerts if a.level == "low"),
            },
            "last_verification": (
                runtime.last_verification.model_dump()
                if runtime.last_verification is not None
                else None
            ),
        }

    @app.get("/report")
    def generate_report() -> Dict[str, Any]:
        alerts = runtime.detector.get_ranked_alerts()
        top_5 = alerts[:5]
        brief, brief_source = runtime.detector.maybe_polish_with_grok(top_5)
        threats = runtime.threat_intel.get_all_threats()
        verification = runtime.integrity.verify_all(actor="report_generator")
        runtime.last_verification = verification
        batches = runtime.integrity.get_batches(limit=10)
        custody = runtime.integrity.get_custody_log(limit=10)
        generated_at = datetime.now(timezone.utc).isoformat()

        md_lines = [
            "# CyberLog Actionable Intelligence Report",
            f"**Generated (UTC):** {generated_at}",
            f"**Executive Summary ({brief_source}):** {brief}",
            "",
            "## Top Ranked Threats (Storage 2: Normalized Events & Scoring)",
        ]
        if not top_5:
            md_lines.append("_No active public IP alerts recorded yet._")
        else:
            for rank, item in enumerate(top_5, start=1):
                mitre_str = ", ".join(
                    f"{m['id']} ({m['name']})" for m in item.mitre_techniques
                ) or "None"
                md_lines.append(
                    f"{rank}. **{item.ip}** — **{item.level.upper()}** (Score: {item.score}) | "
                    f"MITRE: {mitre_str} | {item.summary_sentence}"
                )

        md_lines.extend(
            [
                "",
                "## Threat Intelligence Sources (Threat Table)",
                f"- Active Indicators: {len(threats)} (Primary feed: {cfg.feodo_feed_url})",
                "",
                "## Evidence Integrity & Chain of Custody (Storage 3)",
                f"- **Verification Status:** {verification.status}",
                f"- **Sealed Batches Checked:** {verification.sealed_batches_checked} "
                f"({verification.sealed_lines_checked} lines; {verification.open_unsealed_lines} open buffer lines)",
                f"- **Verifier Summary:** {verification.summary}",
                "",
                "### Recent Chain of Custody (Last 10 Entries)",
            ]
        )
        for entry in custody:
            md_lines.append(
                f"- `{entry['timestamp']}` | **{entry['actor']}** | `{entry['action']}` | {entry['details']}"
            )
        md_lines.extend(
            [
                "",
                "---",
                "*Honest Disclosure: Log traffic in this demonstration is simulated with an accelerated clock; "
                "botnet C2 IP indicators are sourced from abuse.ch Feodo Tracker.*",
            ]
        )

        return {
            "generated_at": generated_at,
            "executive_brief": brief,
            "brief_source": brief_source,
            "top_alerts": [a.model_dump() for a in top_5],
            "threat_count": len(threats),
            "verification": verification.model_dump(),
            "recent_batches": batches,
            "recent_custody": custody,
            "markdown": "\n".join(md_lines),
        }

    return app


app = create_app()

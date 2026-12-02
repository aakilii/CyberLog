"""Detector engine: threat correlation, heuristic scoring ladder, MITRE mapping, Isolation Forest, and retro-hunt."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import httpx
import numpy as np
from pydantic import BaseModel
from sklearn.ensemble import IsolationForest

from app.config import MITRE_TECHNIQUES, RiskLevel, Settings, score_to_level, settings
from app.threat_intel import ThreatIntelManager, ThreatRecord


_IPV4_EXTRACT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_NUMBER_EXTRACT_RE = re.compile(r"\b\d+(?:\.\d+)?\b")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_utc(ts: str) -> datetime:
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def fact_check_ai_summary(ai_text: str, allowed_facts_text: str) -> bool:
    """Reject AI text if it invents any IP address or number absent from the verified input."""
    if not ai_text or not ai_text.strip():
        return False

    allowed_ips = set(_IPV4_EXTRACT_RE.findall(allowed_facts_text))
    found_ips = set(_IPV4_EXTRACT_RE.findall(ai_text))
    if not found_ips.issubset(allowed_ips):
        return False

    # Strip IPs before checking standalone numbers so IP octets do not interfere
    ai_no_ips = _IPV4_EXTRACT_RE.sub(" ", ai_text)
    facts_no_ips = _IPV4_EXTRACT_RE.sub(" ", allowed_facts_text)
    allowed_nums = set(_NUMBER_EXTRACT_RE.findall(facts_no_ips))
    found_nums = set(_NUMBER_EXTRACT_RE.findall(ai_no_ips))
    return found_nums.issubset(allowed_nums)


class RankedIpAlert(BaseModel):
    """Prioritized security intelligence item for one public source IP."""

    ip: str
    score: int
    level: RiskLevel
    on_bad_list: bool
    threat_source: Optional[str] = None
    total_events: int
    failed_logins: int
    max_fails_5m: int
    successful_logins: int
    sensitive_hits: int
    anomaly_flagged: bool = False
    anomaly_score: float = 0.0
    top_anomaly_drivers: List[str] = []
    mitre_techniques: List[Dict[str, str]] = []
    reasons: List[str] = []
    summary_sentence: str
    recommended_action: str = ""
    first_seen: str
    last_seen: str
    line_ids: List[int] = []


class DetectionCycleSummary(BaseModel):
    """Result returned by one incremental or retro-hunt detection run."""

    mode: str
    evaluated_ips: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    watch_notes_count: int
    ran_at: str


class DetectorEngine:
    """Correlates parsed events against threat feeds, computes scores, and runs ML anomaly checks."""

    def __init__(
        self, threat_intel: ThreatIntelManager, cfg: Settings = settings
    ) -> None:
        self._cfg = cfg
        self._threat_intel = threat_intel
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self._cfg.events_db_path),
            timeout=30.0,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=10000;")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS watch_notes (
                        ip TEXT PRIMARY KEY,
                        threat_source TEXT NOT NULL,
                        confidence TEXT NOT NULL,
                        first_matched_at TEXT NOT NULL,
                        last_seen_at TEXT NOT NULL,
                        event_count INTEGER NOT NULL,
                        note TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS ip_risk_scores (
                        ip TEXT PRIMARY KEY,
                        score INTEGER NOT NULL,
                        level TEXT NOT NULL,
                        on_bad_list INTEGER NOT NULL,
                        threat_source TEXT,
                        total_events INTEGER NOT NULL,
                        failed_logins INTEGER NOT NULL,
                        max_fails_5m INTEGER NOT NULL,
                        successful_logins INTEGER NOT NULL,
                        sensitive_hits INTEGER NOT NULL,
                        anomaly_flagged INTEGER NOT NULL,
                        anomaly_score REAL NOT NULL,
                        top_anomaly_drivers_json TEXT NOT NULL,
                        mitre_json TEXT NOT NULL,
                        reasons_json TEXT NOT NULL,
                        summary_sentence TEXT NOT NULL,
                        recommended_action TEXT NOT NULL DEFAULT '',
                        first_seen TEXT NOT NULL,
                        last_seen TEXT NOT NULL,
                        line_ids_json TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    """
                )
                cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(ip_risk_scores)").fetchall()
                }
                if "recommended_action" not in cols:
                    conn.execute(
                        "ALTER TABLE ip_risk_scores ADD COLUMN recommended_action TEXT NOT NULL DEFAULT ''"
                    )

    @staticmethod
    def _compute_sliding_brute_force(
        fail_times: Sequence[datetime], window_seconds: int, min_fails: int
    ) -> Tuple[int, Optional[datetime]]:
        """Return (max failed logins inside any log-time window, earliest threshold timestamp)."""
        if not fail_times:
            return 0, None

        max_count = 0
        first_trigger: Optional[datetime] = None
        left = 0
        for right, ts_right in enumerate(fail_times):
            while (ts_right - fail_times[left]).total_seconds() > window_seconds:
                left += 1
            count = right - left + 1
            if count > max_count:
                max_count = count
            if count >= min_fails and first_trigger is None:
                first_trigger = ts_right
        return max_count, first_trigger

    def _compute_isolation_forest(
        self, feature_rows: Dict[str, List[float]]
    ) -> Tuple[Dict[str, bool], Dict[str, float], Dict[str, List[str]]]:
        """Run Isolation Forest over per-IP behavioral vectors when baseline IP count is sufficient."""
        flagged: Dict[str, bool] = {ip: False for ip in feature_rows}
        scores: Dict[str, float] = {ip: 0.0 for ip in feature_rows}
        drivers: Dict[str, List[str]] = {ip: [] for ip in feature_rows}

        if len(feature_rows) < self._cfg.ml_min_ips_required:
            return flagged, scores, drivers

        ips = list(feature_rows.keys())
        matrix = np.array([feature_rows[ip] for ip in ips], dtype=float)
        feature_names = [
            "total_events",
            "failed_logins",
            "max_fails_5m",
            "sensitive_hits",
            "unique_templates",
            "unique_users",
        ]

        # Standardize slightly for attribution comparison while keeping Isolation Forest deterministic
        medians = np.median(matrix, axis=0)
        stds = np.std(matrix, axis=0)
        stds = np.where(stds < 1e-6, 1.0, stds)

        model = IsolationForest(
            n_estimators=100,
            contamination=self._cfg.ml_contamination,
            random_state=42,
        )
        preds = model.fit_predict(matrix)
        raw_scores = -model.decision_function(matrix)  # Higher means more anomalous

        for idx, ip in enumerate(ips):
            is_outlier = bool(preds[idx] == -1)
            flagged[ip] = is_outlier
            scores[ip] = round(float(raw_scores[idx]), 4)
            if is_outlier:
                z_vals = (matrix[idx] - medians) / stds
                ranked_idx = np.argsort(-z_vals)
                top_reasons: List[str] = []
                for f_idx in ranked_idx[:2]:
                    if z_vals[f_idx] > 0.5:
                        top_reasons.append(
                            f"{feature_names[f_idx]}={int(matrix[idx][f_idx])} "
                            f"(+{z_vals[f_idx]:.1f}σ above peer median)"
                        )
                drivers[ip] = top_reasons
        return flagged, scores, drivers

    def run_detection(
        self, full_rescan: bool = False
    ) -> DetectionCycleSummary:
        """Correlate parsed public IP events with threats and update ranked scores."""
        with self._lock:
            with self._connect() as conn:
                if not full_rescan:
                    pending = conn.execute(
                        "SELECT COUNT(*) FROM log_events WHERE processed_by_detector = 0"
                    ).fetchone()[0]
                    if pending == 0:
                        existing = conn.execute(
                            "SELECT level FROM ip_risk_scores"
                        ).fetchall()
                        wn_count = conn.execute(
                            "SELECT COUNT(*) FROM watch_notes"
                        ).fetchone()[0]
                        return DetectionCycleSummary(
                            mode="idle",
                            evaluated_ips=len(existing),
                            critical_count=sum(1 for r in existing if r["level"] == "critical"),
                            high_count=sum(1 for r in existing if r["level"] == "high"),
                            medium_count=sum(1 for r in existing if r["level"] == "medium"),
                            low_count=sum(1 for r in existing if r["level"] == "low"),
                            watch_notes_count=int(wn_count),
                            ran_at=_utc_now_iso(),
                        )

                conn.execute(
                    "UPDATE log_events SET processed_by_detector = 1 WHERE processed_by_detector = 0"
                )

                rows = conn.execute(
                    """
                    SELECT line_id, log_time_utc, template_id, ip, user_name, action
                    FROM log_events
                    WHERE parse_ok = 1 AND is_private = 0 AND ip IS NOT NULL
                    ORDER BY log_time_utc ASC, line_id ASC
                    """
                ).fetchall()

                grouped: Dict[str, List[sqlite3.Row]] = {}
                for row in rows:
                    grouped.setdefault(str(row["ip"]), []).append(row)

                # Build feature vectors across all active public IPs for Isolation Forest
                feature_rows: Dict[str, List[float]] = {}
                per_ip_metrics: Dict[str, Dict[str, Any]] = {}

                for ip, events in grouped.items():
                    fail_times: List[datetime] = []
                    success_times: List[datetime] = []
                    sensitive_times: List[datetime] = []
                    templates_seen: Set[int] = set()
                    users_seen: Set[str] = set()
                    line_ids: List[int] = []

                    for ev in events:
                        ts = _parse_utc(str(ev["log_time_utc"]))
                        line_ids.append(int(ev["line_id"]))
                        templates_seen.add(int(ev["template_id"]))
                        if ev["user_name"]:
                            users_seen.add(str(ev["user_name"]))
                        act = str(ev["action"])
                        if act == "failed_login":
                            fail_times.append(ts)
                        elif act == "successful_login":
                            success_times.append(ts)
                        elif act == "sensitive_request":
                            sensitive_times.append(ts)

                    max_fails_5m, first_brute_time = self._compute_sliding_brute_force(
                        fail_times,
                        self._cfg.brute_force_window_seconds,
                        self._cfg.brute_force_min_fails,
                    )
                    feature_rows[ip] = [
                        float(len(events)),
                        float(len(fail_times)),
                        float(max_fails_5m),
                        float(len(sensitive_times)),
                        float(len(templates_seen)),
                        float(len(users_seen)),
                    ]
                    per_ip_metrics[ip] = {
                        "total_events": len(events),
                        "failed_logins": len(fail_times),
                        "max_fails_5m": max_fails_5m,
                        "first_brute_time": first_brute_time,
                        "successful_logins": len(success_times),
                        "success_times": success_times,
                        "sensitive_hits": len(sensitive_times),
                        "sensitive_times": sensitive_times,
                        "first_seen": str(events[0]["log_time_utc"]),
                        "last_seen": str(events[-1]["log_time_utc"]),
                        "line_ids": line_ids,
                    }

                ml_flagged, ml_scores, ml_drivers = self._compute_isolation_forest(
                    feature_rows
                )

                now_iso = _utc_now_iso()
                counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}

                if full_rescan:
                    conn.execute("DELETE FROM watch_notes")
                    conn.execute("DELETE FROM ip_risk_scores")

                for ip, metrics in per_ip_metrics.items():
                    threat: Optional[ThreatRecord] = self._threat_intel.lookup_ip(ip)
                    on_bad_list = threat is not None
                    score = self._cfg.score_seen_base
                    reasons: List[str] = [
                        f"Observed {metrics['total_events']} public event(s) in system logs (+{self._cfg.score_seen_base})."
                    ]
                    mitre_list: List[Dict[str, str]] = []

                    if on_bad_list and threat is not None:
                        score += self._cfg.score_bad_ip_match
                        reasons.append(
                            f"IP matched threat feed '{threat.source}' (+{self._cfg.score_bad_ip_match})."
                        )
                        m = MITRE_TECHNIQUES["known_c2_comms"]
                        mitre_list.append(
                            {
                                "id": m.technique_id,
                                "name": m.name,
                                "tactic": m.tactic,
                            }
                        )
                        conn.execute(
                            """
                            INSERT INTO watch_notes (
                                ip, threat_source, confidence, first_matched_at,
                                last_seen_at, event_count, note
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(ip) DO UPDATE SET
                                threat_source = excluded.threat_source,
                                last_seen_at = excluded.last_seen_at,
                                event_count = excluded.event_count,
                                note = excluded.note
                            """,
                            (
                                ip,
                                threat.source,
                                threat.confidence,
                                metrics["first_seen"],
                                metrics["last_seen"],
                                metrics["total_events"],
                                f"Watch note: IP appears on {threat.source}; monitoring follow-up actions.",
                            ),
                        )

                    has_brute_force = (
                        metrics["max_fails_5m"] >= self._cfg.brute_force_min_fails
                    )
                    if has_brute_force:
                        score += self._cfg.score_brute_force
                        reasons.append(
                            f"{metrics['max_fails_5m']} failed logins within a 5-minute log window (+{self._cfg.score_brute_force})."
                        )
                        m = MITRE_TECHNIQUES["brute_force"]
                        mitre_list.append(
                            {"id": m.technique_id, "name": m.name, "tactic": m.tactic}
                        )

                    first_brute_time: Optional[datetime] = metrics["first_brute_time"]
                    success_after_brute = bool(
                        first_brute_time is not None
                        and any(t >= first_brute_time for t in metrics["success_times"])
                    )
                    sensitive_after_brute = bool(
                        first_brute_time is not None
                        and any(t >= first_brute_time for t in metrics["sensitive_times"])
                    )
                    bad_ip_follow_up = bool(
                        on_bad_list
                        and (
                            metrics["successful_logins"] > 0
                            or metrics["sensitive_hits"] > 0
                        )
                    )

                    if success_after_brute or sensitive_after_brute or bad_ip_follow_up:
                        score += self._cfg.score_post_compromise_or_sensitive
                        if success_after_brute or (
                            on_bad_list and metrics["successful_logins"] > 0
                        ):
                            reasons.append(
                                f"Successful login occurred after suspicious activity (+{self._cfg.score_post_compromise_or_sensitive})."
                            )
                            m = MITRE_TECHNIQUES["valid_accounts"]
                            mitre_list.append(
                                {"id": m.technique_id, "name": m.name, "tactic": m.tactic}
                            )
                        else:
                            reasons.append(
                                f"Sensitive endpoint access (/admin or config) after suspicious activity (+{self._cfg.score_post_compromise_or_sensitive})."
                            )
                            m = MITRE_TECHNIQUES["exploit_public_app"]
                            mitre_list.append(
                                {"id": m.technique_id, "name": m.name, "tactic": m.tactic}
                            )

                    is_ml_anomaly = ml_flagged.get(ip, False)
                    if is_ml_anomaly:
                        score += self._cfg.score_anomaly_bonus
                        driver_txt = (
                            "; ".join(ml_drivers[ip])
                            if ml_drivers[ip]
                            else "multi-feature outlier"
                        )
                        reasons.append(
                            f"Isolation Forest flagged anomalous traffic ({driver_txt}) (+{self._cfg.score_anomaly_bonus})."
                        )

                    level = score_to_level(score)
                    counts[level] += 1

                    # Deduplicate MITRE list cleanly preserving order
                    dedup_mitre: List[Dict[str, str]] = []
                    seen_mid: Set[str] = set()
                    for item in mitre_list:
                        if item["id"] not in seen_mid:
                            seen_mid.add(item["id"])
                            dedup_mitre.append(item)

                    summary_sentence = self._build_summary_sentence(
                        ip=ip,
                        level=level,
                        score=score,
                        on_bad_list=on_bad_list,
                        threat_source=threat.source if threat else None,
                        max_fails_5m=metrics["max_fails_5m"],
                        successful_logins=metrics["successful_logins"],
                        sensitive_hits=metrics["sensitive_hits"],
                        mitre_list=dedup_mitre,
                    )
                    recommended_action = self._build_recommended_action(
                        ip=ip,
                        level=level,
                        on_bad_list=on_bad_list,
                        max_fails_5m=metrics["max_fails_5m"],
                        successful_logins=metrics["successful_logins"],
                        sensitive_hits=metrics["sensitive_hits"],
                    )

                    conn.execute(
                        """
                        INSERT INTO ip_risk_scores (
                            ip, score, level, on_bad_list, threat_source,
                            total_events, failed_logins, max_fails_5m, successful_logins,
                            sensitive_hits, anomaly_flagged, anomaly_score,
                            top_anomaly_drivers_json, mitre_json, reasons_json,
                            summary_sentence, recommended_action, first_seen, last_seen,
                            line_ids_json, updated_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(ip) DO UPDATE SET
                            score = excluded.score,
                            level = excluded.level,
                            on_bad_list = excluded.on_bad_list,
                            threat_source = excluded.threat_source,
                            total_events = excluded.total_events,
                            failed_logins = excluded.failed_logins,
                            max_fails_5m = excluded.max_fails_5m,
                            successful_logins = excluded.successful_logins,
                            sensitive_hits = excluded.sensitive_hits,
                            anomaly_flagged = excluded.anomaly_flagged,
                            anomaly_score = excluded.anomaly_score,
                            top_anomaly_drivers_json = excluded.top_anomaly_drivers_json,
                            mitre_json = excluded.mitre_json,
                            reasons_json = excluded.reasons_json,
                            summary_sentence = excluded.summary_sentence,
                            recommended_action = excluded.recommended_action,
                            first_seen = excluded.first_seen,
                            last_seen = excluded.last_seen,
                            line_ids_json = excluded.line_ids_json,
                            updated_at = excluded.updated_at
                        """,
                        (
                            ip,
                            score,
                            level,
                            1 if on_bad_list else 0,
                            threat.source if threat else None,
                            metrics["total_events"],
                            metrics["failed_logins"],
                            metrics["max_fails_5m"],
                            metrics["successful_logins"],
                            metrics["sensitive_hits"],
                            1 if is_ml_anomaly else 0,
                            ml_scores.get(ip, 0.0),
                            json.dumps(ml_drivers.get(ip, [])),
                            json.dumps(dedup_mitre),
                            json.dumps(reasons),
                            summary_sentence,
                            recommended_action,
                            metrics["first_seen"],
                            metrics["last_seen"],
                            json.dumps(metrics["line_ids"]),
                            now_iso,
                        ),
                    )

                wn_count = conn.execute(
                    "SELECT COUNT(*) FROM watch_notes"
                ).fetchone()[0]
                return DetectionCycleSummary(
                    mode="retro_hunt" if full_rescan else "incremental",
                    evaluated_ips=len(per_ip_metrics),
                    critical_count=counts["critical"],
                    high_count=counts["high"],
                    medium_count=counts["medium"],
                    low_count=counts["low"],
                    watch_notes_count=int(wn_count),
                    ran_at=now_iso,
                )

    @staticmethod
    def _build_summary_sentence(
        ip: str,
        level: RiskLevel,
        score: int,
        on_bad_list: bool,
        threat_source: Optional[str],
        max_fails_5m: int,
        successful_logins: int,
        sensitive_hits: int,
        mitre_list: List[Dict[str, str]],
    ) -> str:
        """Build a clear, deterministic plain-English summary sentence from verified facts."""
        parts: List[str] = []
        if on_bad_list and threat_source:
            parts.append(f"listed on {threat_source}")
        if max_fails_5m >= 5:
            parts.append(f"sent {max_fails_5m} failed logins in 5 minutes")
        if successful_logins > 0 and (on_bad_list or max_fails_5m >= 5):
            parts.append(f"achieved {successful_logins} successful login(s)")
        elif sensitive_hits > 0:
            parts.append(f"accessed {sensitive_hits} sensitive endpoint(s)")

        mitre_tags = ", ".join(m["id"] for m in mitre_list)
        mitre_suffix = f" [MITRE: {mitre_tags}]" if mitre_tags else ""

        if not parts:
            return (
                f"{ip} generated routine public traffic (score {score}, {level.upper()}). "
                "No threat indicators or suspicious escalation detected."
            )
        joined = "; ".join(parts)
        return (
            f"{level.upper()} priority ({score} pts): {ip} {joined}.{mitre_suffix}"
        )

    @staticmethod
    def _build_recommended_action(
        ip: str,
        level: RiskLevel,
        on_bad_list: bool,
        max_fails_5m: int,
        successful_logins: int,
        sensitive_hits: int,
    ) -> str:
        """Return concrete incident-response guidance grounded in observed activity."""
        if level == "critical" and on_bad_list and sensitive_hits > 0:
            return (
                f"Block {ip} at perimeter firewall, invalidate active admin sessions, "
                f"and audit {sensitive_hits} sensitive endpoint hit(s)."
            )
        if level in ("critical", "high") and successful_logins > 0:
            return (
                f"Reset credentials for compromised account(s), terminate sessions from {ip}, "
                "and block IP at firewall."
            )
        if max_fails_5m >= 5:
            return f"Rate-limit or temporarily block {ip} and enforce MFA on login endpoints."
        if on_bad_list:
            return f"Keep {ip} on active watch list; block immediately if authentication or admin probing begins."
        return "No immediate action required; routine traffic within normal baseline."

    def get_ranked_alerts(self) -> List[RankedIpAlert]:
        """Return all scored public IPs ordered highest risk first."""
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT * FROM ip_risk_scores
                    ORDER BY score DESC, last_seen DESC
                    """
                ).fetchall()
                return [
                    RankedIpAlert(
                        ip=str(r["ip"]),
                        score=int(r["score"]),
                        level=r["level"],
                        on_bad_list=bool(r["on_bad_list"]),
                        threat_source=r["threat_source"],
                        total_events=int(r["total_events"]),
                        failed_logins=int(r["failed_logins"]),
                        max_fails_5m=int(r["max_fails_5m"]),
                        successful_logins=int(r["successful_logins"]),
                        sensitive_hits=int(r["sensitive_hits"]),
                        anomaly_flagged=bool(r["anomaly_flagged"]),
                        anomaly_score=float(r["anomaly_score"]),
                        top_anomaly_drivers=json.loads(r["top_anomaly_drivers_json"]),
                        mitre_techniques=json.loads(r["mitre_json"]),
                        reasons=json.loads(r["reasons_json"]),
                        summary_sentence=str(r["summary_sentence"]),
                        recommended_action=str(r["recommended_action"]) if "recommended_action" in r.keys() else "",
                        first_seen=str(r["first_seen"]),
                        last_seen=str(r["last_seen"]),
                        line_ids=json.loads(r["line_ids_json"]),
                    )
                    for r in rows
                ]

    def get_watch_notes(self) -> List[Dict[str, Any]]:
        """Return current quiet threat watch notes."""
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM watch_notes ORDER BY event_count DESC"
                ).fetchall()
                return [dict(r) for r in rows]

    def maybe_polish_with_grok(self, top_alerts: Sequence[RankedIpAlert]) -> Tuple[str, str]:
        """Build executive brief using template fallback or fact-checked Grok AI if configured."""
        if not top_alerts:
            return (
                "No public IP activity has been scored yet. Start the traffic generator to begin live triage.",
                "template",
            )

        urgent = [a for a in top_alerts if a.level in ("critical", "high")]
        fallback_lines = [
            f"Detected {len(urgent)} high/critical priority IP(s) across {len(top_alerts)} active public sources."
        ]
        for alert in list(top_alerts)[:3]:
            fallback_lines.append(alert.summary_sentence)
        fallback_text = " ".join(fallback_lines)

        if not self._cfg.grok_api_key:
            return fallback_text, "template"

        facts_payload = [
            {
                "ip": a.ip,
                "score": a.score,
                "level": a.level,
                "threat_source": a.threat_source,
                "max_fails_5m": a.max_fails_5m,
                "successful_logins": a.successful_logins,
                "sensitive_hits": a.sensitive_hits,
                "mitre": [m["id"] for m in a.mitre_techniques],
            }
            for a in list(top_alerts)[:3]
        ]
        facts_json = json.dumps(facts_payload)
        prompt = (
            "Write 2 to 3 concise plain-English sentences summarizing what a security analyst "
            "should investigate first based ONLY on these verified JSON facts. "
            "Do not invent any IPs or numbers outside this JSON:\n"
            f"{facts_json}"
        )

        try:
            resp = httpx.post(
                self._cfg.grok_api_url,
                headers={
                    "Authorization": f"Bearer {self._cfg.grok_api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": self._cfg.grok_model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.1,
                    "max_tokens": 180,
                },
                timeout=6.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                ai_text = str(data["choices"][0]["message"]["content"]).strip()
                if fact_check_ai_summary(ai_text, facts_json):
                    return ai_text, "grok_fact_checked"
                return fallback_text, "template_fallback_fact_check_rejected"
        except Exception:
            pass
        return fallback_text, "template_fallback"

    def reset_storage(self) -> None:
        """Clear watch notes and scored alerts cleanly for demo rehearsal."""
        with self._lock:
            with self._connect() as conn:
                conn.executescript(
                    """
                    DELETE FROM watch_notes;
                    DELETE FROM ip_risk_scores;
                    """
                )

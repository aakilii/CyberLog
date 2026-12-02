"""Threat Intelligence module: fetches, caches, and indexes multi-feed IP IOCs and CISA KEV."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx
from pydantic import BaseModel

from app.config import Settings, settings
from app.parser import normalize_ip_str


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class ThreatRecord(BaseModel):
    """Normalized threat indicator stored in SQLite and cached in memory."""

    indicator: str
    indicator_type: str = "ip"
    source: str
    source_url: str
    confidence: str = "high"
    first_seen: str
    last_fetched: str
    notes: str = ""


class ThreatFeedStatus(BaseModel):
    """Operational summary of loaded threat intelligence feeds."""

    mode: str
    total_indicators: int
    last_updated: str
    source_url: str
    sample_ips: List[str]
    kev_total_count: int = 0
    kev_catalog_version: str = ""
    sources_active: List[str] = []


class ThreatIntelManager:
    """Manages multi-feed Threat Side data, SQLite threat table, CISA KEV, and O(1) IP set."""

    def __init__(self, cfg: Settings = settings) -> None:
        self._cfg = cfg
        self._cfg.ensure_directories()
        self._lock = threading.RLock()
        self._bad_ips: Dict[str, ThreatRecord] = {}
        self._last_mode: str = "uninitialized"
        self._last_updated: str = _utc_now_iso()
        self._kev_total_count: int = 0
        self._kev_catalog_version: str = ""
        self._kev_latest: List[Dict[str, Any]] = []
        self._sources_active: List[str] = []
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
                    CREATE TABLE IF NOT EXISTS threats (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        indicator TEXT UNIQUE NOT NULL,
                        indicator_type TEXT NOT NULL DEFAULT 'ip',
                        source TEXT NOT NULL,
                        source_url TEXT NOT NULL,
                        confidence TEXT NOT NULL DEFAULT 'high',
                        first_seen TEXT NOT NULL,
                        last_fetched TEXT NOT NULL,
                        notes TEXT NOT NULL DEFAULT ''
                    );
                    """
                )
            self._reload_memory_from_db_locked()

    def _reload_memory_from_db_locked(self) -> None:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM threats ORDER BY id ASC").fetchall()
            self._bad_ips = {
                str(r["indicator"]): ThreatRecord(
                    indicator=str(r["indicator"]),
                    indicator_type=str(r["indicator_type"]),
                    source=str(r["source"]),
                    source_url=str(r["source_url"]),
                    confidence=str(r["confidence"]),
                    first_seen=str(r["first_seen"]),
                    last_fetched=str(r["last_fetched"]),
                    notes=str(r["notes"]),
                )
                for r in rows
            }

    @staticmethod
    def parse_blocklist_text(raw_text: str) -> List[str]:
        """Extract unique valid public IPs while stripping comment and empty lines."""
        seen: set[str] = set()
        ips: List[str] = []
        for raw_line in raw_text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            token = line.split(",")[0].split()[0].strip()
            try:
                canonical, is_private = normalize_ip_str(token)
            except ValueError:
                continue
            if not is_private and canonical not in seen:
                seen.add(canonical)
                ips.append(canonical)
        return ips

    def _fetch_text_feed(
        self, url: str, cache_path: Path, try_live: bool
    ) -> Tuple[str, str]:
        """Return (raw_text, mode) from live HTTP with seamless cached fallback."""
        if try_live:
            try:
                resp = httpx.get(
                    url,
                    timeout=self._cfg.feodo_timeout_seconds,
                    follow_redirects=True,
                )
                if resp.status_code == 200 and len(resp.text.strip()) > 20:
                    cache_path.write_text(resp.text, encoding="utf-8")
                    return resp.text, "live"
            except Exception:
                pass
        if cache_path.exists():
            return cache_path.read_text(encoding="utf-8"), "cached_fallback"
        return "", "unavailable"

    def _load_cisa_kev(self, try_live: bool) -> None:
        raw_json, _ = self._fetch_text_feed(
            self._cfg.cisa_kev_url, self._cfg.kev_cache_path, try_live=try_live
        )
        if not raw_json:
            return
        try:
            data = json.loads(raw_json)
            vulns = data.get("vulnerabilities", [])
            self._kev_total_count = len(vulns)
            self._kev_catalog_version = str(data.get("catalogVersion", ""))
            sorted_vulns = sorted(
                vulns, key=lambda v: str(v.get("dateAdded", "")), reverse=True
            )
            self._kev_latest = [
                {
                    "cve_id": str(v.get("cveID", "")),
                    "vendor": str(v.get("vendorProject", "")),
                    "product": str(v.get("product", "")),
                    "name": str(v.get("vulnerabilityName", "")),
                    "date_added": str(v.get("dateAdded", "")),
                    "required_action": str(v.get("requiredAction", "")),
                }
                for v in sorted_vulns[:12]
            ]
        except Exception:
            pass

    def load_feodo_feed(self, try_live: bool = True) -> ThreatFeedStatus:
        """Load Feodo Tracker + Emerging Threats IP feeds + CISA KEV catalog."""
        feodo_text, feodo_mode = self._fetch_text_feed(
            self._cfg.feodo_feed_url, self._cfg.feodo_cache_path, try_live=try_live
        )
        et_text, et_mode = self._fetch_text_feed(
            self._cfg.et_compromised_url, self._cfg.et_cache_path, try_live=try_live
        )
        self._load_cisa_kev(try_live=try_live)

        feodo_ips = self.parse_blocklist_text(feodo_text) if feodo_text else []
        et_ips = self.parse_blocklist_text(et_text) if et_text else []

        merged: Dict[str, Tuple[str, str, str, str]] = {}
        for ip in et_ips:
            merged[ip] = (
                "Emerging Threats Compromised",
                self._cfg.et_compromised_url,
                "medium",
                "Proofpoint Emerging Threats compromised host list",
            )
        for ip in feodo_ips:
            if ip in merged:
                merged[ip] = (
                    "abuse.ch Feodo Tracker + Emerging Threats",
                    self._cfg.feodo_feed_url,
                    "high",
                    "Multi-feed confirmed botnet C2 and compromised IP",
                )
            else:
                merged[ip] = (
                    "abuse.ch Feodo Tracker",
                    self._cfg.feodo_feed_url,
                    "high",
                    "Active botnet C2 IP blocklist",
                )

        now = _utc_now_iso()
        with self._lock:
            with self._connect() as conn:
                conn.executemany(
                    """
                    INSERT INTO threats (
                        indicator, indicator_type, source, source_url,
                        confidence, first_seen, last_fetched, notes
                    )
                    VALUES (?, 'ip', ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(indicator) DO UPDATE SET
                        source = excluded.source,
                        confidence = excluded.confidence,
                        last_fetched = excluded.last_fetched,
                        notes = excluded.notes
                    """,
                    [
                        (ip, src, url, conf, now, now, notes)
                        for ip, (src, url, conf, notes) in merged.items()
                    ],
                )
            self._reload_memory_from_db_locked()
            self._last_mode = (
                "live" if ("live" in (feodo_mode, et_mode)) else "cached_fallback"
            )
            sources: List[str] = []
            if feodo_ips:
                sources.append(f"Feodo Tracker ({len(feodo_ips)})")
            if et_ips:
                sources.append(f"Emerging Threats ({len(et_ips)})")
            if self._kev_total_count:
                sources.append(f"CISA KEV ({self._kev_total_count} CVEs)")
            self._sources_active = sources
            self._last_updated = now
            return self.get_status()

    def lookup_ip(self, ip: Optional[str]) -> Optional[ThreatRecord]:
        """Perform an O(1) exact in-memory lookup for a canonical public IP."""
        if not ip:
            return None
        with self._lock:
            return self._bad_ips.get(ip)

    def add_indicator(
        self,
        raw_ip: str,
        source: str = "Retro-Hunt Analyst Feed",
        notes: str = "Added live to hunt historical and incoming logs",
    ) -> ThreatRecord:
        """Validate and add a new bad IP indicator for immediate retro-hunt matching."""
        canonical, is_private = normalize_ip_str(raw_ip)
        if is_private:
            raise ValueError(f"{canonical} is an internal/private IP, not a public IOC.")
        now = _utc_now_iso()
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO threats (
                        indicator, indicator_type, source, source_url,
                        confidence, first_seen, last_fetched, notes
                    )
                    VALUES (?, 'ip', ?, 'manual://retro-hunt', 'high', ?, ?, ?)
                    ON CONFLICT(indicator) DO UPDATE SET
                        source = excluded.source,
                        last_fetched = excluded.last_fetched,
                        notes = excluded.notes
                    """,
                    (canonical, source, now, now, notes),
                )
            self._reload_memory_from_db_locked()
            self._last_updated = now
            return self._bad_ips[canonical]

    def get_all_threats(self) -> List[Dict[str, Any]]:
        """Return active threat indicators (Feodo & Retro-Hunt prioritized first)."""
        with self._lock:
            records = sorted(
                self._bad_ips.values(),
                key=lambda r: (
                    0 if ("Feodo" in r.source or "Retro" in r.source) else 1,
                    r.indicator,
                ),
            )
            return [rec.model_dump() for rec in records]

    def get_latest_kev(self) -> List[Dict[str, Any]]:
        """Return the most recently added CISA Known Exploited Vulnerabilities."""
        with self._lock:
            return list(self._kev_latest)

    def get_status(self) -> ThreatFeedStatus:
        """Return summary statistics about loaded threat intelligence."""
        with self._lock:
            all_ips = [r["indicator"] for r in self.get_all_threats()]
            return ThreatFeedStatus(
                mode=self._last_mode,
                total_indicators=len(all_ips),
                last_updated=self._last_updated,
                source_url=self._cfg.feodo_feed_url,
                sample_ips=all_ips[:10],
                kev_total_count=self._kev_total_count,
                kev_catalog_version=self._kev_catalog_version,
                sources_active=list(self._sources_active),
            )

    def reset_to_cached_feed(self) -> ThreatFeedStatus:
        """Clear dynamically added retro-hunt IPs and reload only cached feeds."""
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM threats")
            self._bad_ips.clear()
        return self.load_feodo_feed(try_live=False)

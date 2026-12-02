"""Log normalization engine: Drain3 templating, Pydantic validation, and Storage 2 (SQLite)."""

from __future__ import annotations

import ipaddress
import re
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional, Sequence, Tuple

from drain3 import TemplateMiner
from drain3.file_persistence import FilePersistence
from drain3.masking import MaskingInstruction
from drain3.template_miner_config import TemplateMinerConfig
from pydantic import BaseModel, Field, field_validator

from app.config import SENSITIVE_PATHS, Settings, settings


ActionType = Literal[
    "request",
    "sensitive_request",
    "failed_login",
    "successful_login",
    "unparsed",
]
LogFormatType = Literal["web_access", "linux_auth", "unknown"]

_WEB_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
)

_LINUX_AUTH_RE = re.compile(
    r'^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+'
    r'(?P<host>\S+)\s+sshd\[\d+\]:\s+'
    r'(?P<outcome>Failed|Accepted)\s+password\s+for\s+(?:invalid user\s+)?'
    r'(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+\d+'
)


_INTERNAL_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
)

_INTERNAL_IPV6_NETS = (
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)


def normalize_ip_str(raw_ip: str) -> Tuple[str, bool]:
    """Normalize leading zeros in IPv4 octets, validate IP syntax, and return (canonical_ip, is_private)."""
    candidate = raw_ip.strip()
    if "." in candidate and ":" not in candidate:
        parts = candidate.split(".")
        if len(parts) == 4 and all(p.isdigit() for p in parts):
            candidate = ".".join(str(int(p)) for p in parts)
    ip_obj = ipaddress.ip_address(candidate)
    if isinstance(ip_obj, ipaddress.IPv4Address):
        is_private = any(ip_obj in net for net in _INTERNAL_IPV4_NETS) or ip_obj.is_multicast
    else:
        is_private = any(ip_obj in net for net in _INTERNAL_IPV6_NETS) or ip_obj.is_multicast
    return str(ip_obj), is_private


def parse_timestamp_to_utc_iso(raw_ts: str, log_type: LogFormatType) -> str:
    """Parse log timestamps across supported formats and normalize them to UTC ISO-8601."""
    cleaned = raw_ts.strip()
    if log_type == "web_access":
        dt = datetime.strptime(cleaned, "%d/%b/%Y:%H:%M:%S %z")
        return dt.astimezone(timezone.utc).isoformat()

    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


class ParsedEventSchema(BaseModel):
    """Strict Pydantic blueprint verifying parsed log fields before database insertion."""

    line_id: int
    received_at: str
    log_time_utc: str
    log_type: LogFormatType
    template_id: int
    template_text: str
    ip: Optional[str] = None
    is_private: bool = False
    user_name: Optional[str] = None
    action: ActionType
    request_path: Optional[str] = None
    status_code: Optional[int] = Field(default=None, ge=100, le=599)
    parse_ok: bool = True
    error_reason: Optional[str] = None

    @field_validator("ip")
    @classmethod
    def validate_ip_if_present(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        canonical, _ = normalize_ip_str(value)
        return canonical


def _build_drain3_miner(cfg: Settings) -> TemplateMiner:
    """Create a Drain3 TemplateMiner configured with IP, path, and numeric masking."""
    miner_cfg = TemplateMinerConfig()
    miner_cfg.drain_depth = 4
    miner_cfg.drain_sim_th = 0.45
    miner_cfg.drain_max_children = 100
    miner_cfg.masking_instructions = [
        MaskingInstruction(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "IP"),
        MaskingInstruction(
            r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
            "TIMESTAMP",
        ),
        MaskingInstruction(r"\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4}", "TIMESTAMP"),
        MaskingInstruction(r"(?<=port )\d+", "PORT"),
        MaskingInstruction(r"(?<=sshd\[)\d+(?=\])", "PID"),
    ]
    persistence = FilePersistence(str(cfg.drain3_state_path))
    return TemplateMiner(persistence_handler=persistence, config=miner_cfg)


class LogParser:
    """Normalizes raw log lines into Storage 2 (SQLite WAL) without ever dropping lines."""

    def __init__(self, cfg: Settings = settings) -> None:
        self._cfg = cfg
        self._cfg.ensure_directories()
        self._lock = threading.RLock()
        self._miner = _build_drain3_miner(cfg)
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
                    CREATE TABLE IF NOT EXISTS templates (
                        template_id INTEGER PRIMARY KEY,
                        template_text TEXT NOT NULL,
                        usage_count INTEGER NOT NULL DEFAULT 0
                    );

                    CREATE TABLE IF NOT EXISTS log_events (
                        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        line_id INTEGER UNIQUE NOT NULL,
                        received_at TEXT NOT NULL,
                        log_time_utc TEXT NOT NULL,
                        log_type TEXT NOT NULL,
                        template_id INTEGER NOT NULL,
                        ip TEXT,
                        is_private INTEGER NOT NULL DEFAULT 0,
                        user_name TEXT,
                        action TEXT NOT NULL,
                        request_path TEXT,
                        status_code INTEGER,
                        parse_ok INTEGER NOT NULL,
                        error_reason TEXT,
                        processed_by_detector INTEGER NOT NULL DEFAULT 0
                    );

                    CREATE INDEX IF NOT EXISTS idx_log_events_ip
                        ON log_events(ip);

                    CREATE INDEX IF NOT EXISTS idx_log_events_detector
                        ON log_events(processed_by_detector);

                    CREATE INDEX IF NOT EXISTS idx_log_events_time
                        ON log_events(log_time_utc);
                    """
                )

    def _extract_fields(
        self, line_id: int, received_at: str, raw_text: str, template_id: int, template_text: str
    ) -> ParsedEventSchema:
        stripped = raw_text.strip()

        web_match = _WEB_ACCESS_RE.match(stripped)
        if web_match:
            try:
                canonical_ip, is_private = normalize_ip_str(web_match.group("ip"))
                log_time_utc = parse_timestamp_to_utc_iso(
                    web_match.group("ts"), "web_access"
                )
                raw_path = web_match.group("path")
                clean_path = raw_path.split("?", 1)[0]
                status_code = int(web_match.group("status"))
                user_raw = web_match.group("user")
                user_name = None if user_raw == "-" else user_raw

                if clean_path in SENSITIVE_PATHS or any(
                    clean_path.startswith(p + "/") for p in SENSITIVE_PATHS
                ):
                    action: ActionType = "sensitive_request"
                elif clean_path == "/login" and status_code in (401, 403):
                    action = "failed_login"
                elif clean_path == "/login" and status_code == 200:
                    action = "successful_login"
                else:
                    action = "request"

                return ParsedEventSchema(
                    line_id=line_id,
                    received_at=received_at,
                    log_time_utc=log_time_utc,
                    log_type="web_access",
                    template_id=template_id,
                    template_text=template_text,
                    ip=canonical_ip,
                    is_private=is_private,
                    user_name=user_name,
                    action=action,
                    request_path=clean_path,
                    status_code=status_code,
                    parse_ok=True,
                )
            except Exception as exc:
                return ParsedEventSchema(
                    line_id=line_id,
                    received_at=received_at,
                    log_time_utc=received_at,
                    log_type="web_access",
                    template_id=template_id,
                    template_text=template_text,
                    action="unparsed",
                    parse_ok=False,
                    error_reason=f"Web log validation error: {exc}",
                )

        auth_match = _LINUX_AUTH_RE.match(stripped)
        if auth_match:
            try:
                canonical_ip, is_private = normalize_ip_str(auth_match.group("ip"))
                log_time_utc = parse_timestamp_to_utc_iso(
                    auth_match.group("ts"), "linux_auth"
                )
                outcome = auth_match.group("outcome")
                action = "failed_login" if outcome == "Failed" else "successful_login"
                return ParsedEventSchema(
                    line_id=line_id,
                    received_at=received_at,
                    log_time_utc=log_time_utc,
                    log_type="linux_auth",
                    template_id=template_id,
                    template_text=template_text,
                    ip=canonical_ip,
                    is_private=is_private,
                    user_name=auth_match.group("user"),
                    action=action,
                    request_path=None,
                    status_code=None,
                    parse_ok=True,
                )
            except Exception as exc:
                return ParsedEventSchema(
                    line_id=line_id,
                    received_at=received_at,
                    log_time_utc=received_at,
                    log_type="linux_auth",
                    template_id=template_id,
                    template_text=template_text,
                    action="unparsed",
                    parse_ok=False,
                    error_reason=f"Linux auth validation error: {exc}",
                )

        return ParsedEventSchema(
            line_id=line_id,
            received_at=received_at,
            log_time_utc=received_at,
            log_type="unknown",
            template_id=template_id,
            template_text=template_text,
            action="unparsed",
            parse_ok=False,
            error_reason="Line did not match supported web_access or linux_auth formats.",
        )

    def parse_and_store_batch(
        self, lines: Sequence[Tuple[int, str, str]]
    ) -> List[ParsedEventSchema]:
        """Parse (line_id, received_at, raw_text) records and store all rows in Storage 2."""
        if not lines:
            return []

        events: List[ParsedEventSchema] = []
        with self._lock:
            with self._connect() as conn:
                for line_id, received_at, raw_text in lines:
                    mine_res = self._miner.add_log_message(raw_text)
                    template_id = int(mine_res["cluster_id"])
                    template_text = str(mine_res["template_mined"])

                    conn.execute(
                        """
                        INSERT INTO templates (template_id, template_text, usage_count)
                        VALUES (?, ?, 1)
                        ON CONFLICT(template_id) DO UPDATE SET
                            template_text = excluded.template_text,
                            usage_count = templates.usage_count + 1
                        """,
                        (template_id, template_text),
                    )

                    event = self._extract_fields(
                        line_id=line_id,
                        received_at=received_at,
                        raw_text=raw_text,
                        template_id=template_id,
                        template_text=template_text,
                    )
                    conn.execute(
                        """
                        INSERT INTO log_events (
                            line_id, received_at, log_time_utc, log_type, template_id,
                            ip, is_private, user_name, action, request_path, status_code,
                            parse_ok, error_reason, processed_by_detector
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                        """,
                        (
                            event.line_id,
                            event.received_at,
                            event.log_time_utc,
                            event.log_type,
                            event.template_id,
                            event.ip,
                            1 if event.is_private else 0,
                            event.user_name,
                            event.action,
                            event.request_path,
                            event.status_code,
                            1 if event.parse_ok else 0,
                            event.error_reason,
                        ),
                    )
                    events.append(event)
        return events

    def get_parse_failures(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Return recent log lines that failed parsing so no evidence vanishes silently."""
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT event_id, line_id, received_at, log_type, template_id, error_reason
                    FROM log_events
                    WHERE parse_ok = 0
                    ORDER BY event_id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
                return [dict(r) for r in rows]

    def get_templates(self, limit: int = 30) -> List[Dict[str, Any]]:
        """Return discovered Drain3 log templates ordered by frequency."""
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM templates ORDER BY usage_count DESC LIMIT ?",
                    (limit,),
                ).fetchall()
                return [dict(r) for r in rows]

    def get_event_stats(self) -> Dict[str, int]:
        """Return event parsing counters from Storage 2."""
        with self._lock:
            with self._connect() as conn:
                total = conn.execute("SELECT COUNT(*) FROM log_events").fetchone()[0]
                failures = conn.execute(
                    "SELECT COUNT(*) FROM log_events WHERE parse_ok = 0"
                ).fetchone()[0]
                templates = conn.execute("SELECT COUNT(*) FROM templates").fetchone()[0]
                return {
                    "total_events": int(total),
                    "parse_failures": int(failures),
                    "templates_discovered": int(templates),
                }

    def reset_storage(self) -> None:
        """Reset parsed events, templates, and Drain3 state cleanly for demo rehearsal."""
        with self._lock:
            with self._connect() as conn:
                conn.executescript(
                    """
                    DELETE FROM log_events;
                    DELETE FROM templates;
                    DELETE FROM sqlite_sequence WHERE name = 'log_events';
                    """
                )
            if self._cfg.drain3_state_path.exists():
                self._cfg.drain3_state_path.unlink()
            self._miner = _build_drain3_miner(self._cfg)

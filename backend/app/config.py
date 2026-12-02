"""Central configuration for the Signal from the Noise backend."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, FrozenSet, Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


RiskLevel = Literal["low", "medium", "high", "critical"]


@dataclass(frozen=True, slots=True)
class MitreTechnique:
    """Represents a MITRE ATT&CK technique mapped from observed log behavior."""

    technique_id: str
    name: str
    tactic: str
    summary: str


MITRE_TECHNIQUES: Dict[str, MitreTechnique] = {
    "brute_force": MitreTechnique(
        technique_id="T1110",
        name="Brute Force",
        tactic="Credential Access",
        summary="Repeated failed authentication attempts from one source IP in a short window.",
    ),
    "valid_accounts": MitreTechnique(
        technique_id="T1078",
        name="Valid Accounts",
        tactic="Initial Access",
        summary="Successful login following suspicious activity or originating from a known threat IP.",
    ),
    "exploit_public_app": MitreTechnique(
        technique_id="T1190",
        name="Exploit Public-Facing Application",
        tactic="Initial Access",
        summary="Probing or accessing sensitive web endpoints such as admin consoles or config secrets.",
    ),
    "known_c2_comms": MitreTechnique(
        technique_id="T1071",
        name="Application Layer Protocol",
        tactic="Command and Control",
        summary="Traffic originating from an IP listed on an active botnet or command-and-control feed.",
    ),
}

SENSITIVE_PATHS: FrozenSet[str] = frozenset(
    {
        "/admin",
        "/admin/login",
        "/wp-admin",
        "/wp-login.php",
        "/.env",
        "/.git/config",
        "/api/admin",
        "/config",
        "/phpmyadmin",
    }
)


class Settings(BaseSettings):
    """Typed runtime settings loaded from environment variables or defaults."""

    model_config = SettingsConfigDict(
        env_prefix="CYBERLOG_",
        env_file=".env",
        extra="ignore",
    )

    app_name: str = "CyberLog — Signal from the Noise"
    api_host: str = "127.0.0.1"
    api_port: int = 8000

    # Directory anchors
    project_root: Path = Field(
        default_factory=lambda: Path(__file__).resolve().parents[2]
    )
    backend_root: Path = Field(
        default_factory=lambda: Path(__file__).resolve().parents[1]
    )

    # Threat Intelligence Feeds
    feodo_feed_url: str = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
    et_compromised_url: str = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
    cisa_kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    feodo_timeout_seconds: float = 4.0

    # Batch Sealing & Integrity Rules
    batch_max_lines: int = 20
    batch_max_age_seconds: float = 10.0
    genesis_hash: str = "0" * 64

    # Detector & Heuristic Alert Ladder Weights (starting rules, not scientific constants)
    brute_force_min_fails: int = 5
    brute_force_window_seconds: int = 300
    score_seen_base: int = 5
    score_bad_ip_match: int = 40
    score_brute_force: int = 30
    score_post_compromise_or_sensitive: int = 35
    score_anomaly_bonus: int = 15

    # Isolation Forest Settings (stretch ML signal)
    ml_min_ips_required: int = 6
    ml_contamination: float = 0.15

    # Optional Grok API Configuration (stretch plain-English polish)
    grok_api_key: str | None = None
    grok_api_url: str = "https://api.x.ai/v1/chat/completions"
    grok_model: str = "grok-3-mini"

    @property
    def data_dir(self) -> Path:
        return self.backend_root / "data"

    @property
    def raw_logs_path(self) -> Path:
        """Storage 1: Append-only raw log lines exactly as ingested."""
        return self.data_dir / "raw_logs" / "raw_logs.jsonl"

    @property
    def events_db_path(self) -> Path:
        """Storage 2: SQLite WAL database for parsed events, templates, threats, and alerts."""
        return self.data_dir / "events" / "cyberlog.db"

    @property
    def integrity_db_path(self) -> Path:
        """Storage 3: SQLite WAL database for line hashes, batch roots, and custody chain."""
        return self.data_dir / "integrity" / "integrity.db"

    @property
    def second_copy_roots_path(self) -> Path:
        """Independent append-only witness log of sealed batch Merkle roots."""
        return self.data_dir / "integrity_backup" / "sealed_roots.jsonl"

    @property
    def feodo_cache_path(self) -> Path:
        """Local fallback copy of the abuse.ch Feodo Tracker IP blocklist."""
        return self.data_dir / "feeds" / "feodo_blocklist.txt"

    @property
    def et_cache_path(self) -> Path:
        """Local fallback copy of Proofpoint Emerging Threats compromised IPs."""
        return self.data_dir / "feeds" / "et_compromised.txt"

    @property
    def kev_cache_path(self) -> Path:
        """Local fallback copy of the CISA Known Exploited Vulnerabilities catalog."""
        return self.data_dir / "feeds" / "cisa_kev.json"

    @property
    def drain3_state_path(self) -> Path:
        """Serialized Drain3 template miner state."""
        return self.data_dir / "drain3_state.bin"

    def ensure_directories(self) -> None:
        """Create all required data directories if they do not exist yet."""
        for path in (
            self.raw_logs_path.parent,
            self.events_db_path.parent,
            self.integrity_db_path.parent,
            self.second_copy_roots_path.parent,
            self.feodo_cache_path.parent,
        ):
            path.mkdir(parents=True, exist_ok=True)


def score_to_level(score: int) -> RiskLevel:
    """Convert a numeric risk score into the 4-level alert ladder."""
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


settings = Settings()
settings.ensure_directories()

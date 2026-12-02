"""Cryptographic integrity engine: Storage 1 (raw logs) and Storage 3 (hashes, Merkle roots, custody)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Sequence, Tuple

from pydantic import BaseModel

from app.config import Settings, settings


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted cleanly as ISO-8601."""
    return datetime.now(timezone.utc).isoformat()


def sha256_text(text: str) -> str:
    """Compute the SHA-256 hex digest of the exact UTF-8 bytes of a log line."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_pair_bytes(left: bytes, right: bytes) -> bytes:
    """Hash two 32-byte sibling nodes into one 32-byte parent node."""
    digest = hashlib.sha256()
    digest.update(left)
    digest.update(right)
    return digest.digest()


def _pad_odd_layer(layer: List[bytes]) -> List[bytes]:
    """Duplicate the final node when a Merkle layer has an odd count."""
    if len(layer) % 2 != 0:
        return layer + [layer[-1]]
    return layer


def build_merkle_root(line_hashes: Sequence[str]) -> str:
    """Build a hex Merkle root from an ordered list of SHA-256 leaf hashes."""
    if not line_hashes:
        raise ValueError("Cannot build a Merkle root from an empty hash list.")
    layer = [bytes.fromhex(h) for h in line_hashes]
    while len(layer) > 1:
        layer = _pad_odd_layer(layer)
        layer = [
            _sha256_pair_bytes(layer[i], layer[i + 1])
            for i in range(0, len(layer), 2)
        ]
    return layer[0].hex()


def build_merkle_proof(line_hashes: Sequence[str], index: int) -> List[Dict[str, str]]:
    """Generate a Merkle audit path proving one line belongs to a batch root."""
    if not line_hashes:
        raise ValueError("Cannot build a Merkle proof from an empty hash list.")
    if index < 0 or index >= len(line_hashes):
        raise ValueError(f"Leaf index {index} out of range [0, {len(line_hashes)}).")

    layer = [bytes.fromhex(h) for h in line_hashes]
    proof: List[Dict[str, str]] = []
    idx = index
    while len(layer) > 1:
        layer = _pad_odd_layer(layer)
        if idx % 2 == 0:
            sibling_idx = idx + 1
            direction = "right"
        else:
            sibling_idx = idx - 1
            direction = "left"
        proof.append({"sibling": layer[sibling_idx].hex(), "direction": direction})
        layer = [
            _sha256_pair_bytes(layer[i], layer[i + 1])
            for i in range(0, len(layer), 2)
        ]
        idx //= 2
    return proof


def verify_merkle_proof(
    leaf_hash: str, proof: Sequence[Dict[str, str]], expected_root: str
) -> bool:
    """Verify a single line's Merkle audit path against the expected batch root."""
    current = bytes.fromhex(leaf_hash)
    for step in proof:
        sibling = bytes.fromhex(step["sibling"])
        if step["direction"] == "right":
            current = _sha256_pair_bytes(current, sibling)
        else:
            current = _sha256_pair_bytes(sibling, current)
    return current.hex() == expected_root


def compute_chain_hash(
    batch_id: int, prev_chain_hash: str, merkle_root: str, line_count: int
) -> str:
    """Bind a sealed batch's Merkle root to the preceding batch in the chain."""
    payload = f"{batch_id}|{prev_chain_hash}|{merkle_root}|{line_count}"
    return sha256_text(payload)


def compute_custody_hash(
    timestamp: str,
    actor: str,
    action: str,
    batch_id: Optional[int],
    details: str,
    prev_hash: str,
) -> str:
    """Compute a tamper-evident SHA-256 link for one chain-of-custody entry."""
    batch_part = "" if batch_id is None else str(batch_id)
    payload = f"{timestamp}|{actor}|{action}|{batch_part}|{details}|{prev_hash}"
    return sha256_text(payload)


class IngestedLineResult(BaseModel):
    """Metadata returned immediately after hashing and persisting one raw line."""

    line_id: int
    received_at: str
    source: str
    sha256_hash: str


class TamperIssue(BaseModel):
    """Exact location and explanation of one integrity failure."""

    check: str
    batch_id: Optional[int] = None
    line_id: Optional[int] = None
    custody_id: Optional[int] = None
    message: str


class VerificationReport(BaseModel):
    """Full result produced by running the integrity verifier."""

    status: Literal["OK", "TAMPERED"]
    checked_at: str
    sealed_batches_checked: int
    sealed_lines_checked: int
    open_unsealed_lines: int
    custody_entries_checked: int
    issues: List[TamperIssue]
    summary: str


class TamperSimulationResult(BaseModel):
    """Summary returned after running Attacker Move 1 or Move 2."""

    move: Literal["move_1", "move_2"]
    batch_id: int
    line_id: int
    original_preview: str
    tampered_preview: str
    description: str


class IntegrityManager:
    """Coordinates Storage 1 (raw logs), Storage 3 (integrity DB), and second-copy roots."""

    def __init__(self, cfg: Settings = settings) -> None:
        self._cfg = cfg
        self._cfg.ensure_directories()
        self._lock = threading.RLock()
        self._oldest_open_monotonic: Optional[float] = None
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self._cfg.integrity_db_path),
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
                    CREATE TABLE IF NOT EXISTS line_hashes (
                        line_id INTEGER PRIMARY KEY,
                        received_at TEXT NOT NULL,
                        source TEXT NOT NULL,
                        sha256_hash TEXT NOT NULL,
                        batch_id INTEGER
                    );

                    CREATE INDEX IF NOT EXISTS idx_line_hashes_batch
                        ON line_hashes(batch_id);

                    CREATE TABLE IF NOT EXISTS batches (
                        batch_id INTEGER PRIMARY KEY,
                        start_line_id INTEGER NOT NULL,
                        end_line_id INTEGER NOT NULL,
                        line_count INTEGER NOT NULL,
                        merkle_root TEXT NOT NULL,
                        prev_chain_hash TEXT NOT NULL,
                        chain_hash TEXT NOT NULL,
                        sealed_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS custody_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        action TEXT NOT NULL,
                        batch_id INTEGER,
                        details TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        own_hash TEXT NOT NULL
                    );
                    """
                )
            if not self._cfg.raw_logs_path.exists():
                self._cfg.raw_logs_path.touch()
            if not self._cfg.second_copy_roots_path.exists():
                self._cfg.second_copy_roots_path.touch()

    def _append_custody_locked(
        self,
        conn: sqlite3.Connection,
        actor: str,
        action: str,
        details: str,
        batch_id: Optional[int] = None,
    ) -> None:
        row = conn.execute(
            "SELECT own_hash FROM custody_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = row["own_hash"] if row else self._cfg.genesis_hash
        ts = utc_now_iso()
        own_hash = compute_custody_hash(ts, actor, action, batch_id, details, prev_hash)
        conn.execute(
            """
            INSERT INTO custody_log (timestamp, actor, action, batch_id, details, prev_hash, own_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, actor, action, batch_id, details, prev_hash, own_hash),
        )

    def ingest_raw_lines(
        self, items: Sequence[Tuple[str, str]], actor: str = "ingest_api"
    ) -> List[IngestedLineResult]:
        """Hash raw log lines first and persist them to Storage 1 and Storage 3."""
        if not items:
            return []

        results: List[IngestedLineResult] = []
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT COALESCE(MAX(line_id), 0) AS max_id FROM line_hashes"
                ).fetchone()
                next_id = int(row["max_id"]) + 1

                raw_records: List[str] = []
                for source, raw_text in items:
                    received_at = utc_now_iso()
                    line_hash = sha256_text(raw_text)
                    line_id = next_id
                    next_id += 1

                    raw_records.append(
                        json.dumps(
                            {
                                "line_id": line_id,
                                "received_at": received_at,
                                "source": source,
                                "raw_text": raw_text,
                            },
                            ensure_ascii=False,
                        )
                    )
                    conn.execute(
                        """
                        INSERT INTO line_hashes (line_id, received_at, source, sha256_hash, batch_id)
                        VALUES (?, ?, ?, ?, NULL)
                        """,
                        (line_id, received_at, source, line_hash),
                    )
                    results.append(
                        IngestedLineResult(
                            line_id=line_id,
                            received_at=received_at,
                            source=source,
                            sha256_hash=line_hash,
                        )
                    )

                with self._cfg.raw_logs_path.open("a", encoding="utf-8") as raw_file:
                    for rec in raw_records:
                        raw_file.write(rec + "\n")
                    raw_file.flush()

                if self._oldest_open_monotonic is None:
                    self._oldest_open_monotonic = time.monotonic()

                first_id = results[0].line_id
                last_id = results[-1].line_id
                self._append_custody_locked(
                    conn,
                    actor=actor,
                    action="received",
                    details=f"Ingested {len(results)} raw line(s) (line_id {first_id}..{last_id})",
                )
                self._seal_ready_batches_locked(conn, force=False, actor="sealer")

        return results

    def seal_if_due(self, force: bool = False, actor: str = "sealer") -> int:
        """Seal open lines when batch size, max age, or force-seal condition is met."""
        with self._lock:
            with self._connect() as conn:
                return self._seal_ready_batches_locked(conn, force=force, actor=actor)

    def _seal_ready_batches_locked(
        self, conn: sqlite3.Connection, force: bool, actor: str
    ) -> int:
        sealed_count = 0
        while True:
            open_rows = conn.execute(
                """
                SELECT line_id, sha256_hash
                FROM line_hashes
                WHERE batch_id IS NULL
                ORDER BY line_id ASC
                """
            ).fetchall()
            if not open_rows:
                self._oldest_open_monotonic = None
                break

            age_reached = (
                self._oldest_open_monotonic is not None
                and (time.monotonic() - self._oldest_open_monotonic)
                >= self._cfg.batch_max_age_seconds
            )
            if len(open_rows) >= self._cfg.batch_max_lines:
                batch_rows = open_rows[: self._cfg.batch_max_lines]
            elif force or age_reached:
                batch_rows = open_rows
            else:
                break

            last_batch = conn.execute(
                "SELECT batch_id, chain_hash FROM batches ORDER BY batch_id DESC LIMIT 1"
            ).fetchone()
            batch_id = int(last_batch["batch_id"]) + 1 if last_batch else 1
            prev_chain_hash = (
                str(last_batch["chain_hash"]) if last_batch else self._cfg.genesis_hash
            )

            hashes = [str(r["sha256_hash"]) for r in batch_rows]
            start_line_id = int(batch_rows[0]["line_id"])
            end_line_id = int(batch_rows[-1]["line_id"])
            line_count = len(batch_rows)
            merkle_root = build_merkle_root(hashes)
            chain_hash = compute_chain_hash(
                batch_id, prev_chain_hash, merkle_root, line_count
            )
            sealed_at = utc_now_iso()

            conn.execute(
                """
                INSERT INTO batches (
                    batch_id, start_line_id, end_line_id, line_count,
                    merkle_root, prev_chain_hash, chain_hash, sealed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    batch_id,
                    start_line_id,
                    end_line_id,
                    line_count,
                    merkle_root,
                    prev_chain_hash,
                    chain_hash,
                    sealed_at,
                ),
            )
            conn.execute(
                """
                UPDATE line_hashes
                SET batch_id = ?
                WHERE line_id BETWEEN ? AND ? AND batch_id IS NULL
                """,
                (batch_id, start_line_id, end_line_id),
            )

            witness_entry = {
                "batch_id": batch_id,
                "start_line_id": start_line_id,
                "end_line_id": end_line_id,
                "line_count": line_count,
                "merkle_root": merkle_root,
                "chain_hash": chain_hash,
                "sealed_at": sealed_at,
            }
            with self._cfg.second_copy_roots_path.open("a", encoding="utf-8") as wfile:
                wfile.write(json.dumps(witness_entry) + "\n")
                wfile.flush()

            self._append_custody_locked(
                conn,
                actor=actor,
                action="sealed",
                batch_id=batch_id,
                details=(
                    f"Sealed batch {batch_id} ({line_count} lines: {start_line_id}..{end_line_id}, "
                    f"root={merkle_root[:12]}...)"
                ),
            )
            sealed_count += 1

            remaining = len(open_rows) - len(batch_rows)
            self._oldest_open_monotonic = time.monotonic() if remaining > 0 else None

        return sealed_count

    def _read_raw_lines_locked(self) -> Tuple[Dict[int, Dict[str, Any]], List[TamperIssue]]:
        raw_map: Dict[int, Dict[str, Any]] = {}
        issues: List[TamperIssue] = []
        if not self._cfg.raw_logs_path.exists():
            return raw_map, issues

        with self._cfg.raw_logs_path.open("r", encoding="utf-8") as f:
            for idx, line in enumerate(f, start=1):
                stripped = line.rstrip("\r\n")
                if not stripped:
                    continue
                try:
                    record = json.loads(stripped)
                    line_id = int(record["line_id"])
                except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                    issues.append(
                        TamperIssue(
                            check="raw_storage_format",
                            message=f"Corrupt raw log record at file line {idx}: {exc}",
                        )
                    )
                    continue

                if line_id in raw_map:
                    issues.append(
                        TamperIssue(
                            check="raw_storage_duplicate",
                            line_id=line_id,
                            message=f"Duplicate raw entry detected for line_id {line_id}.",
                        )
                    )
                raw_map[line_id] = record
        return raw_map, issues

    def _read_witness_locked(self) -> Tuple[Dict[int, Dict[str, Any]], List[TamperIssue]]:
        witness_map: Dict[int, Dict[str, Any]] = {}
        issues: List[TamperIssue] = []
        if not self._cfg.second_copy_roots_path.exists():
            return witness_map, issues

        with self._cfg.second_copy_roots_path.open("r", encoding="utf-8") as f:
            for idx, line in enumerate(f, start=1):
                stripped = line.rstrip("\r\n")
                if not stripped:
                    continue
                try:
                    record = json.loads(stripped)
                    batch_id = int(record["batch_id"])
                    witness_map[batch_id] = record
                except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                    issues.append(
                        TamperIssue(
                            check="second_copy_format",
                            message=f"Corrupt second-copy witness line {idx}: {exc}",
                        )
                    )
        return witness_map, issues

    def verify_all(self, actor: str = "verifier") -> VerificationReport:
        """Verify raw line hashes, Merkle roots, batch chains, second-copy roots, and custody chain."""
        with self._lock:
            raw_map, issues = self._read_raw_lines_locked()
            witness_map, witness_issues = self._read_witness_locked()
            issues.extend(witness_issues)

            with self._connect() as conn:
                custody_rows = conn.execute(
                    "SELECT * FROM custody_log ORDER BY id ASC"
                ).fetchall()
                batches = conn.execute(
                    "SELECT * FROM batches ORDER BY batch_id ASC"
                ).fetchall()
                open_count_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM line_hashes WHERE batch_id IS NULL"
                ).fetchone()
                open_unsealed_lines = int(open_count_row["cnt"]) if open_count_row else 0

                # 1. Verify Chain of Custody hash links
                expected_custody_prev = self._cfg.genesis_hash
                for crow in custody_rows:
                    cid = int(crow["id"])
                    if str(crow["prev_hash"]) != expected_custody_prev:
                        issues.append(
                            TamperIssue(
                                check="custody_chain_link",
                                custody_id=cid,
                                message=(
                                    f"Custody entry {cid} prev_hash does not link to previous entry."
                                ),
                            )
                        )
                    recomputed_custody = compute_custody_hash(
                        str(crow["timestamp"]),
                        str(crow["actor"]),
                        str(crow["action"]),
                        crow["batch_id"],
                        str(crow["details"]),
                        str(crow["prev_hash"]),
                    )
                    if recomputed_custody != str(crow["own_hash"]):
                        issues.append(
                            TamperIssue(
                                check="custody_entry_hash",
                                custody_id=cid,
                                message=f"Custody entry {cid} payload was altered.",
                            )
                        )
                    expected_custody_prev = str(crow["own_hash"])

                # 2. Verify batch count matches independent witness file
                db_batch_ids = {int(b["batch_id"]) for b in batches}
                for missing_batch in sorted(set(witness_map.keys()) - db_batch_ids):
                    issues.append(
                        TamperIssue(
                            check="missing_batch_in_db",
                            batch_id=missing_batch,
                            message=(
                                f"Batch {missing_batch} exists in second-copy witness file "
                                "but was deleted from integrity database."
                            ),
                        )
                    )

                # 3. Verify each sealed batch and its raw lines
                expected_prev_chain = self._cfg.genesis_hash
                expected_batch_id = 1
                sealed_lines_checked = 0

                for brow in batches:
                    batch_id = int(brow["batch_id"])
                    if batch_id != expected_batch_id:
                        issues.append(
                            TamperIssue(
                                check="batch_sequence",
                                batch_id=batch_id,
                                message=(
                                    f"Expected batch {expected_batch_id}, found batch {batch_id} "
                                    "(possible deleted batch)."
                                ),
                            )
                        )
                    expected_batch_id = batch_id + 1

                    batch_lines = conn.execute(
                        """
                        SELECT line_id, sha256_hash
                        FROM line_hashes
                        WHERE batch_id = ?
                        ORDER BY line_id ASC
                        """,
                        (batch_id,),
                    ).fetchall()
                    sealed_lines_checked += len(batch_lines)

                    expected_line_count = int(brow["line_count"])
                    if len(batch_lines) != expected_line_count:
                        issues.append(
                            TamperIssue(
                                check="batch_line_count",
                                batch_id=batch_id,
                                message=(
                                    f"Batch {batch_id} claims {expected_line_count} lines "
                                    f"but integrity DB holds {len(batch_lines)}."
                                ),
                            )
                        )

                    stored_hashes: List[str] = []
                    for lrow in batch_lines:
                        line_id = int(lrow["line_id"])
                        stored_hash = str(lrow["sha256_hash"])
                        stored_hashes.append(stored_hash)

                        raw_rec = raw_map.get(line_id)
                        if raw_rec is None:
                            issues.append(
                                TamperIssue(
                                    check="raw_line_missing",
                                    batch_id=batch_id,
                                    line_id=line_id,
                                    message=(
                                        f"Batch {batch_id}, line {line_id} is missing from raw log storage."
                                    ),
                                )
                            )
                            continue

                        recomputed_line_hash = sha256_text(str(raw_rec["raw_text"]))
                        if recomputed_line_hash != stored_hash:
                            issues.append(
                                TamperIssue(
                                    check="raw_line_hash_mismatch",
                                    batch_id=batch_id,
                                    line_id=line_id,
                                    message=(
                                        f"TAMPERED raw content at Batch {batch_id}, line {line_id}: "
                                        "recomputed SHA-256 differs from stored hash."
                                    ),
                                )
                            )

                    if stored_hashes:
                        rebuilt_root = build_merkle_root(stored_hashes)
                        if rebuilt_root != str(brow["merkle_root"]):
                            issues.append(
                                TamperIssue(
                                    check="merkle_root_mismatch",
                                    batch_id=batch_id,
                                    message=(
                                        f"Batch {batch_id} Merkle root in integrity DB does not match "
                                        "its line hashes."
                                    ),
                                )
                            )

                    if str(brow["prev_chain_hash"]) != expected_prev_chain:
                        issues.append(
                            TamperIssue(
                                check="batch_chain_prev_mismatch",
                                batch_id=batch_id,
                                message=f"Batch {batch_id} prev_chain_hash link is broken.",
                            )
                        )

                    expected_chain = compute_chain_hash(
                        batch_id,
                        str(brow["prev_chain_hash"]),
                        str(brow["merkle_root"]),
                        expected_line_count,
                    )
                    if expected_chain != str(brow["chain_hash"]):
                        issues.append(
                            TamperIssue(
                                check="batch_chain_hash_mismatch",
                                batch_id=batch_id,
                                message=f"Batch {batch_id} chain_hash does not verify.",
                            )
                        )
                    expected_prev_chain = str(brow["chain_hash"])

                    witness = witness_map.get(batch_id)
                    if witness is None:
                        issues.append(
                            TamperIssue(
                                check="second_copy_missing",
                                batch_id=batch_id,
                                message=(
                                    f"Batch {batch_id} is missing from independent second-copy witness file."
                                ),
                            )
                        )
                    else:
                        if str(witness["merkle_root"]) != str(brow["merkle_root"]) or str(
                            witness["chain_hash"]
                        ) != str(brow["chain_hash"]):
                            issues.append(
                                TamperIssue(
                                    check="second_copy_mismatch",
                                    batch_id=batch_id,
                                    message=(
                                        f"FORGERY DETECTED at Batch {batch_id} (lines "
                                        f"{brow['start_line_id']}..{brow['end_line_id']}): "
                                        "database root/chain was rewritten and no longer matches the "
                                        "independent second-copy witness file."
                                    ),
                                )
                            )

                status: Literal["OK", "TAMPERED"] = "TAMPERED" if issues else "OK"
                summary = (
                    f"All {len(batches)} sealed batch(es) ({sealed_lines_checked} lines) "
                    "and custody records verified intact."
                    if status == "OK"
                    else f"ALERT: Detected {len(issues)} integrity violation(s)! First issue: {issues[0].message}"
                )
                self._append_custody_locked(
                    conn,
                    actor=actor,
                    action="verified",
                    details=f"Verification result: {status} ({len(batches)} batches, {len(issues)} issue(s))",
                )

                return VerificationReport(
                    status=status,
                    checked_at=utc_now_iso(),
                    sealed_batches_checked=len(batches),
                    sealed_lines_checked=sealed_lines_checked,
                    open_unsealed_lines=open_unsealed_lines,
                    custody_entries_checked=len(custody_rows),
                    issues=issues,
                    summary=summary,
                )

    def _ensure_sealed_target_locked(
        self, conn: sqlite3.Connection
    ) -> Tuple[int, int, str]:
        """Ensure at least one sealed batch exists and return (batch_id, line_id, raw_text)."""
        batch = conn.execute(
            "SELECT batch_id, end_line_id FROM batches ORDER BY batch_id DESC LIMIT 1"
        ).fetchone()
        if batch is None:
            self._seal_ready_batches_locked(conn, force=True, actor="sealer")
            batch = conn.execute(
                "SELECT batch_id, end_line_id FROM batches ORDER BY batch_id DESC LIMIT 1"
            ).fetchone()
        if batch is None:
            raise ValueError("No log lines exist yet. Ingest logs before simulating an attack.")

        target_batch_id = int(batch["batch_id"])
        target_line_id = int(batch["end_line_id"])
        raw_map, _ = self._read_raw_lines_locked()
        raw_rec = raw_map.get(target_line_id)
        if raw_rec is None:
            raise ValueError(f"Target line {target_line_id} not found in raw log storage.")
        return target_batch_id, target_line_id, str(raw_rec["raw_text"])

    def _rewrite_raw_line_locked(self, target_line_id: int, new_raw_text: str) -> None:
        lines_out: List[str] = []
        with self._cfg.raw_logs_path.open("r", encoding="utf-8") as f:
            for line in f:
                stripped = line.rstrip("\r\n")
                if not stripped:
                    continue
                rec = json.loads(stripped)
                if int(rec["line_id"]) == target_line_id:
                    rec["raw_text"] = new_raw_text
                lines_out.append(json.dumps(rec, ensure_ascii=False))
        with self._cfg.raw_logs_path.open("w", encoding="utf-8") as f:
            for out in lines_out:
                f.write(out + "\n")
            f.flush()

    def simulate_tamper_move_1(self) -> TamperSimulationResult:
        """Attacker Move 1: Stealth-edit a sealed raw log line without touching DB hashes."""
        with self._lock:
            with self._connect() as conn:
                batch_id, line_id, original_text = self._ensure_sealed_target_locked(conn)
                tampered_text = (
                    original_text.replace("Failed password", "Accepted password")
                    if "Failed password" in original_text
                    else f"{original_text} [TAMPERED_BY_ATTACKER_MOVE_1]"
                )
                if tampered_text == original_text:
                    tampered_text = f"{original_text} [TAMPERED_BY_ATTACKER_MOVE_1]"
                self._rewrite_raw_line_locked(line_id, tampered_text)

                return TamperSimulationResult(
                    move="move_1",
                    batch_id=batch_id,
                    line_id=line_id,
                    original_preview=original_text[:120],
                    tampered_preview=tampered_text[:120],
                    description=(
                        f"Modified raw log line {line_id} in Batch {batch_id} on disk "
                        "without updating integrity database hashes."
                    ),
                )

    def simulate_tamper_move_2(self) -> TamperSimulationResult:
        """Attacker Move 2: Edit a raw line AND forge its hash, Merkle root, and chain in DB."""
        with self._lock:
            with self._connect() as conn:
                batch_id, line_id, original_text = self._ensure_sealed_target_locked(conn)
                tampered_text = (
                    original_text.replace(" 401 ", " 200 ").replace(" 403 ", " 200 ")
                    if (" 401 " in original_text or " 403 " in original_text)
                    else f"{original_text} [FORGED_MOVE_2]"
                )
                if tampered_text == original_text:
                    tampered_text = f"{original_text} [FORGED_MOVE_2]"

                self._rewrite_raw_line_locked(line_id, tampered_text)
                forged_hash = sha256_text(tampered_text)
                conn.execute(
                    "UPDATE line_hashes SET sha256_hash = ? WHERE line_id = ?",
                    (forged_hash, line_id),
                )

                # Recompute Merkle root and forward batch chain inside integrity.db
                subsequent_batches = conn.execute(
                    "SELECT * FROM batches WHERE batch_id >= ? ORDER BY batch_id ASC",
                    (batch_id,),
                ).fetchall()

                prev_row = conn.execute(
                    "SELECT chain_hash FROM batches WHERE batch_id = ?",
                    (batch_id - 1,),
                ).fetchone()
                prev_chain = (
                    str(prev_row["chain_hash"]) if prev_row else self._cfg.genesis_hash
                )

                for brow in subsequent_batches:
                    cur_bid = int(brow["batch_id"])
                    if cur_bid == batch_id:
                        rows = conn.execute(
                            "SELECT sha256_hash FROM line_hashes WHERE batch_id = ? ORDER BY line_id ASC",
                            (cur_bid,),
                        ).fetchall()
                        new_root = build_merkle_root([str(r["sha256_hash"]) for r in rows])
                    else:
                        new_root = str(brow["merkle_root"])

                    new_chain = compute_chain_hash(
                        cur_bid, prev_chain, new_root, int(brow["line_count"])
                    )
                    conn.execute(
                        """
                        UPDATE batches
                        SET merkle_root = ?, prev_chain_hash = ?, chain_hash = ?
                        WHERE batch_id = ?
                        """,
                        (new_root, prev_chain, new_chain, cur_bid),
                    )
                    prev_chain = new_chain

                return TamperSimulationResult(
                    move="move_2",
                    batch_id=batch_id,
                    line_id=line_id,
                    original_preview=original_text[:120],
                    tampered_preview=tampered_text[:120],
                    description=(
                        f"Modified raw log line {line_id} in Batch {batch_id} AND forged its "
                        "SHA-256 hash, Merkle root, and chain inside integrity.db "
                        "(independent second-copy witness file remains untouched)."
                    ),
                )

    def get_line_proof(self, line_id: int) -> Optional[Dict[str, Any]]:
        """Return cryptographic Merkle proof details for one raw log line."""
        with self._lock:
            with self._connect() as conn:
                lrow = conn.execute(
                    "SELECT * FROM line_hashes WHERE line_id = ?", (line_id,)
                ).fetchone()
                if lrow is None:
                    return None
                batch_id = lrow["batch_id"]
                if batch_id is None:
                    return {
                        "line_id": line_id,
                        "sha256_hash": str(lrow["sha256_hash"]),
                        "status": "open_unsealed",
                        "batch_id": None,
                    }
                batch_rows = conn.execute(
                    "SELECT line_id, sha256_hash FROM line_hashes WHERE batch_id = ? ORDER BY line_id ASC",
                    (int(batch_id),),
                ).fetchall()
                brow = conn.execute(
                    "SELECT * FROM batches WHERE batch_id = ?", (int(batch_id),)
                ).fetchone()
                hashes = [str(r["sha256_hash"]) for r in batch_rows]
                ids = [int(r["line_id"]) for r in batch_rows]
                idx = ids.index(line_id)
                proof = build_merkle_proof(hashes, idx)
                return {
                    "line_id": line_id,
                    "sha256_hash": str(lrow["sha256_hash"]),
                    "status": "sealed",
                    "batch_id": int(batch_id),
                    "merkle_root": str(brow["merkle_root"]) if brow else None,
                    "proof_steps": proof,
                }

    def get_raw_lines_by_ids(self, line_ids: Sequence[int]) -> Dict[int, Dict[str, Any]]:
        """Lookup original raw log entries from Storage 1 for specific line IDs."""
        wanted = set(line_ids)
        if not wanted:
            return {}
        with self._lock:
            raw_map, _ = self._read_raw_lines_locked()
            return {lid: raw_map[lid] for lid in wanted if lid in raw_map}

    def get_custody_log(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Return the most recent chain-of-custody records."""
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM custody_log ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
                return [dict(r) for r in rows]

    def get_evidence_custody_for_lines(
        self, line_ids: Sequence[int]
    ) -> Dict[str, Any]:
        """Return per-line hashes, batch seals, and matching chain-of-custody entries for one IP."""
        unique_ids = sorted(set(int(x) for x in line_ids))
        if not unique_ids:
            return {"lines": [], "custody_records": []}

        with self._lock:
            with self._connect() as conn:
                placeholders = ",".join("?" for _ in unique_ids)
                line_rows = conn.execute(
                    f"""
                    SELECT lh.line_id, lh.received_at, lh.source, lh.sha256_hash, lh.batch_id,
                           b.merkle_root, b.chain_hash, b.sealed_at
                    FROM line_hashes lh
                    LEFT JOIN batches b ON lh.batch_id = b.batch_id
                    WHERE lh.line_id IN ({placeholders})
                    ORDER BY lh.line_id DESC
                    """,
                    tuple(unique_ids),
                ).fetchall()

                batch_ids = {
                    int(r["batch_id"]) for r in line_rows if r["batch_id"] is not None
                }
                min_line_time = min(str(r["received_at"]) for r in line_rows) if line_rows else ""

                custody_rows = conn.execute(
                    "SELECT * FROM custody_log ORDER BY id ASC"
                ).fetchall()

                matched_custody: List[Dict[str, Any]] = []
                wanted_set = set(unique_ids)
                for crow in custody_rows:
                    action = str(crow["action"])
                    cbatch = crow["batch_id"]
                    details = str(crow["details"])
                    if action == "sealed" and cbatch is not None and int(cbatch) in batch_ids:
                        matched_custody.append(dict(crow))
                    elif action == "received":
                        # Check if custody entry range (line_id A..B) covers any of this IP's lines
                        if "line_id " in details and ".." in details:
                            try:
                                span = details.split("line_id ", 1)[1].rstrip(")")
                                a_str, b_str = span.split("..", 1)
                                a_id, b_id = int(a_str), int(b_str)
                                if any(a_id <= lid <= b_id for lid in wanted_set):
                                    matched_custody.append(dict(crow))
                            except Exception:
                                pass
                    elif action == "verified" and str(crow["timestamp"]) >= min_line_time:
                        matched_custody.append(dict(crow))

                return {
                    "lines": [dict(r) for r in line_rows],
                    "custody_records": list(reversed(matched_custody)),
                }

    def get_batches(self, limit: int = 20) -> List[Dict[str, Any]]:
        """Return the most recent sealed Merkle batches."""
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM batches ORDER BY batch_id DESC LIMIT ?", (limit,)
                ).fetchall()
                return [dict(r) for r in rows]

    def get_counts(self) -> Dict[str, int]:
        """Return current raw line, sealed batch, and open buffer counts."""
        with self._lock:
            with self._connect() as conn:
                total_lines = conn.execute("SELECT COUNT(*) FROM line_hashes").fetchone()[0]
                sealed_batches = conn.execute("SELECT COUNT(*) FROM batches").fetchone()[0]
                open_lines = conn.execute(
                    "SELECT COUNT(*) FROM line_hashes WHERE batch_id IS NULL"
                ).fetchone()[0]
                return {
                    "total_lines": int(total_lines),
                    "sealed_batches": int(sealed_batches),
                    "open_lines": int(open_lines),
                }

    def reset_storage(self) -> None:
        """Clear all integrity and raw log files cleanly for fresh demo rehearsals."""
        with self._lock:
            self._oldest_open_monotonic = None
            with self._connect() as conn:
                conn.executescript(
                    """
                    DELETE FROM line_hashes;
                    DELETE FROM batches;
                    DELETE FROM custody_log;
                    DELETE FROM sqlite_sequence WHERE name = 'custody_log';
                    """
                )
            self._cfg.raw_logs_path.write_text("", encoding="utf-8")
            self._cfg.second_copy_roots_path.write_text("", encoding="utf-8")

"""Tests for cryptographic integrity, Merkle proofs, deletion checks, and attacker simulations."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from app.config import Settings
from app.integrity import (
    IntegrityManager,
    build_merkle_proof,
    build_merkle_root,
    sha256_text,
    verify_merkle_proof,
)


def _make_manager(tmp_path: Path) -> IntegrityManager:
    cfg = Settings(backend_root=tmp_path, batch_max_lines=5, batch_max_age_seconds=10.0)
    return IntegrityManager(cfg)


def test_merkle_odd_leaf_padding_and_proof() -> None:
    hashes = [sha256_text(f"log-{i}") for i in range(5)]
    root = build_merkle_root(hashes)
    assert len(root) == 64
    for idx, leaf in enumerate(hashes):
        proof = build_merkle_proof(hashes, idx)
        assert verify_merkle_proof(leaf, proof, root) is True


def test_clean_seal_and_attacker_move_1_and_move_2(tmp_path: Path) -> None:
    mgr = _make_manager(tmp_path)
    mgr.ingest_raw_lines([("nginx", f"event line {i}") for i in range(1, 8)])

    counts = mgr.get_counts()
    assert counts["total_lines"] == 7
    assert counts["sealed_batches"] == 1
    assert counts["open_lines"] == 2

    clean_report = mgr.verify_all()
    assert clean_report.status == "OK"
    assert clean_report.sealed_batches_checked == 1
    assert clean_report.sealed_lines_checked == 5
    assert clean_report.open_unsealed_lines == 2

    # Move 1: edit raw line only
    m1 = mgr.simulate_tamper_move_1()
    r1 = mgr.verify_all()
    assert r1.status == "TAMPERED"
    assert any(
        issue.check == "raw_line_hash_mismatch"
        and issue.batch_id == m1.batch_id
        and issue.line_id == m1.line_id
        for issue in r1.issues
    )

    # Move 2: edit raw line AND forge hash, Merkle root, and chain inside integrity.db
    m2 = mgr.simulate_tamper_move_2()
    r2 = mgr.verify_all()
    assert r2.status == "TAMPERED"
    assert any(
        issue.check == "second_copy_mismatch" and issue.batch_id == m2.batch_id
        for issue in r2.issues
    )


def test_detects_deleted_raw_line_and_broken_custody_chain(tmp_path: Path) -> None:
    mgr = _make_manager(tmp_path)
    mgr.ingest_raw_lines([("sshd", f"auth line {i}") for i in range(1, 6)])

    # Delete line 3 from Storage 1 (raw_logs.jsonl)
    raw_lines = mgr._cfg.raw_logs_path.read_text(encoding="utf-8").splitlines()
    kept = [ln for ln in raw_lines if json.loads(ln)["line_id"] != 3]
    mgr._cfg.raw_logs_path.write_text("\n".join(kept) + "\n", encoding="utf-8")

    rep_del = mgr.verify_all()
    assert rep_del.status == "TAMPERED"
    assert any(
        issue.check == "raw_line_missing" and issue.line_id == 3 and issue.batch_id == 1
        for issue in rep_del.issues
    )

    # Also test custody log deletion/tampering detection
    mgr.reset_storage()
    mgr.ingest_raw_lines([("sshd", f"fresh {i}") for i in range(1, 6)])
    mgr.verify_all()
    with sqlite3.connect(str(mgr._cfg.integrity_db_path)) as conn:
        conn.execute("UPDATE custody_log SET details = 'forged' WHERE id = 1")
    rep_custody = mgr.verify_all()
    assert rep_custody.status == "TAMPERED"
    assert any(issue.check == "custody_entry_hash" for issue in rep_custody.issues)

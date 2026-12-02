# CyberLog — Signal from the Noise

Connects live threat intelligence (**abuse.ch Feodo Tracker**, **Emerging Threats Compromised IPs**, and **CISA KEV**) with internal system logs (**Nginx/web access** and **Linux sshd auth**), isolates real attacks from background noise using deterministic rules + **MITRE ATT&CK** + **Drain3** + **Isolation Forest**, and proves log integrity using **SHA-256**, **Merkle Trees**, **batch chaining**, an independent **second-copy witness file**, and a hash-chained **Chain of Custody (COP)**.

## Architecture & Folder Layout

- `backend/app/config.py` — Typed settings, paths for the 3 separated storages, MITRE ATT&CK catalog, and scoring rules.
- `backend/app/integrity.py` — **Storage 1** (`raw_logs.jsonl`), **Storage 3** (`integrity.db` + `sealed_roots.jsonl`), Merkle tree proofs, full Verifier, and Attacker Move 1 / Move 2 tamper simulations.
- `backend/app/parser.py` — **Storage 2** (`cyberlog.db` SQLite WAL), Drain3 template miner with IP/token masking, deterministic regex extractors, UTC conversion, and `parse_ok=False` fault preservation.
- `backend/app/threat_intel.py` — Live threat intel fetcher (Feodo Tracker, Emerging Threats Compromised IPs, CISA KEV) with local cache fallback and Retro-Hunt indicator insertion.
- `backend/app/detector.py` — Decoupled correlation engine, 4-level risk ladder (`low`/`medium`/`high`/`critical`), log-time sliding-window brute-force detection, Isolation Forest anomaly scoring, and fact-checked Grok AI polish.
- `backend/app/main.py` — FastAPI backend, background batch sealer & detector, `/threat-matrix`, per-IP `/alerts/{ip}/evidence` trace, and 3-source `.md` intelligence report endpoint.
- `backend/scripts/generator.py` — Simulated UTC log generator (normal baseline, innocent busy IP, unlisted brute force + valid-account compromise, planted Feodo C2 IP, sleeper retro-hunt IP, internal IPs, and malformed lines).
- `frontend/app.py` — Clean white Streamlit console with 5 focused views:
  1. **Dashboard** — Risk summary, attack alerts, recommended actions, and watch notes.
  2. **Live Logs** — Live stream controls, raw incoming log table, and malformed parse-failure queue.
  3. **Threats & MITRE** — Live Threat Feed vs. Internal Logs matrix, MITRE ATT&CK matrix, and Retro-Hunt.
  4. **AI & Templates** — Drain3 log templates alongside an Isolation Forest behavior scatter plot.
  5. **Chain of Custody (COP)** — Verifier, Attacker Move 1 & 2 tests, visual Merkle batch chain, per-IP end-to-end evidence trace, and `.md` report export.

## Quick Start

1. **Start Backend API:**
   ```powershell
   .venv\Scripts\uvicorn.exe app.main:app --app-dir backend --host 127.0.0.1 --port 8000
   ```
2. **Start Frontend Console:**
   ```powershell
   .venv\Scripts\streamlit.exe run frontend\app.py --server.port 8501 --server.address 127.0.0.1
   ```
3. **Run Tests:**
   ```powershell
   .venv\Scripts\python.exe -m pytest -v
   ```
4. **(Optional) Stream Logs from CLI:**
   ```powershell
   .venv\Scripts\python.exe backend\scripts\generator.py
   ```
   *(Or start/stop the stream directly inside **2. Live Logs** in the UI.)*

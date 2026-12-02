# CyberLog — Signal from the Noise

Connects real global cyber threat intelligence (**abuse.ch Feodo Tracker**) to live internal system logs (**Nginx/web access** + **Linux sshd auth**), ranks what needs immediate attention using transparent scoring rules + **MITRE ATT&CK** + **Isolation Forest**, and proves log evidence was never tampered with using **SHA-256**, **Merkle Trees**, **batch chaining**, an independent **second-copy roots file**, and a hash-chained **Chain of Custody**.

## Folder Layout

- `backend/app/config.py` — Typed settings, paths for the 3 separated storages, scoring rules, and MITRE ATT&CK table.
- `backend/app/integrity.py` — **Storage 1** (`raw_logs.jsonl`), **Storage 3** (`integrity.db` + `sealed_roots.jsonl`), Merkle proofs, Verifier, and Attacker Move 1 / Move 2 simulations.
- `backend/app/parser.py` — **Storage 2** (`cyberlog.db` SQLite WAL), Drain3 template mining with IP masking, deterministic extractors, UTC conversion, and `parse_ok=False` capture.
- `backend/app/threat_intel.py` — Live abuse.ch Feodo Tracker fetcher with local cache fallback and O(1) in-memory lookup set.
- `backend/app/detector.py` — Decoupled detector, 4-level scoring ladder, log-time sliding-window brute-force check, Isolation Forest outlier boost, Retro-Hunt, and fact-checked Grok AI polish.
- `backend/app/main.py` — FastAPI server, background batch sealer & detector, and 3-source intelligence report generator.
- `backend/scripts/generator.py` — Accelerated simulated UTC log generator (normal baseline, innocent busy IP, unlisted slow brute force, planted real Feodo IP, sleeper retro-hunt IP, and malformed lines).
- `frontend/app.py` — Streamlit Command Center with 2-second live fragment refresh.

## Quick Start

1. **Start Backend API:**
   ```powershell
   .venv\Scripts\uvicorn.exe app.main:app --app-dir backend --host 127.0.0.1 --port 8000
   ```
2. **Start Frontend Dashboard:**
   ```powershell
   .venv\Scripts\streamlit.exe run frontend\app.py --server.port 8501 --server.address 127.0.0.1
   ```
3. **Run Tests:**
   ```powershell
   .venv\Scripts\python.exe -m pytest -v
   ```
4. **(Optional) Stream logs from CLI:**
   ```powershell
   .venv\Scripts\python.exe backend\scripts\generator.py
   ```
   *(Or simply click **Start Live Log Stream** inside the dashboard!)*

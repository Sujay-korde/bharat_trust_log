# Bharat Trust Log (BTL) — `v0.1-proto`

> **INCURSION 2027 · Sector 04: Glass Wall (`GW-4`)**
> **SYNTHETIC DEMO ONLY — DO NOT SUBMIT REAL PII.**
> BTL is a privacy-preserving, append-only tamper-evidence overlay prototype. It **never** claims legal validity, factual truth at origin, or immunity to tampering. It uses **zero** blockchain/tokens, **zero** central PII/document databases, **zero** AI approvals, and **zero** live government APIs (`NF02`).

## Architecture & Trust Zones (`ADR-01`, `ADR-13`)

| Zone | Services | Default Port(s) | Separate SQLite WAL DB(s) |
|---|---|---|---|
| **TB-1** (Mock Depts) | `tb1-rev` (MH Revenue), `tb1-rti` (RTI MH v2.0-style), `tb1-land` (e-Ferfar-style) | `8201`, `8202`, `8203` | `tb1-rev.db`, `tb1-rti.db`, `tb1-land.db` |
| **TB-2** (Log Operator) | `tb2-btl` (FastAPI OpenAPI 3.1, custom RFC 9162 Merkle engine) | `8000` | `tb2-btl.db` |
| **TB-3** (Oversight) | 3× C2SP v1.1.0 witnesses + `COMP-09` Record Monitor + `COMP-10` Log Monitor | `8101–8103`, `8301`, `8302` | `tb3-witness-{1,2,3}.db`, `tb3-record-monitor.db`, `tb3-log-monitor.db` |
| **TB-4** (Client) | Offline-first React + TypeScript + Vite + Tailwind PWA (`@noble/ed25519` + Web Crypto) | `4173` | Zero server DB (local static assets + `sw.js`) |

> **Simulated Independence Disclosure (`A02`):** In this prototype, all 9 backend/oversight services run on a single host with separate processes, separate keys/tokens, and separate SQLite WAL databases. Production deployment replaces SQLite WAL with PostgreSQL HA + Go `transparency-dev/tessera` across independently operated organizations (`ADR-01`).

## Quick Start (Native 1-Command Launch — No Docker Required)

**Prerequisites:** Python `3.12` + `uv`, Node.js (tested on host Node), Chrome (only for E2E).

```powershell
# 1. Start all 9 services + strict-CSP PWA gateway + deterministic synthetic seed
uv run python scripts/dev_stack.py --with-pwa --seed

# Open http://127.0.0.1:4173 in your browser. Press Ctrl+C to stop cleanly.
```

POSIX / Makefile shortcuts:
- `make dev` — runs `scripts/dev_stack.py --with-pwa --seed`
- `make smoke` — runs fresh-temp-dir `TEST-28` native startup check (`scripts/dev_stack.py --smoke-test`)
- `make e2e` — runs real full-stack system Chrome E2E (`tests/e2e/pw_live_e2e.py`)
- `make bench` — runs `BM-01`–`BM-07` (`scripts/run_benchmarks.py` → `docs/benchmarks/e5_benchmark_report.md`)
- `make demo-faults` — runs standalone CLI drills `FS-01`–`FS-11` (`scripts/simulate_faults.py --drill all`)
- `make test` / `make lint` / `make typecheck` / `make web-test` / `make web-build`

> **Docker Compose status (`TEST-28`):** `docker-compose.yml` isolates all 9 services across `net_tb1_tb2`, `net_tb2_tb3`, and internal `net_tb1_rm` with loopback-only published ports and `BTL_TEST_FAULTS` unset (defaults to `0`). `docker compose up --build` is **`NOT EXECUTED — Docker not installed on host`**. Note also `tb4-verifier-pwa` builds via `apps/verifier-pwa/Dockerfile` separately from `docker-compose.yml`.

## Locked Demo Parameters (`ADR-06`, `ADR-09`, `ADR-14`)
- `CHECKPOINT_INTERVAL_SEC=5` · `INCLUSION_DEADLINE_SEC=60`
- `BACKDATING_WINDOW_HOURS=24` (`NORMAL` > 24h rejected HTTP `422`)
- `WITNESS_CLOCK_SKEW_SEC=300` · `MAX_PAYLOAD_BYTES=16384` (max depth `6`, max string `256`, no floats, no duplicate keys)
- `STALE_CHECKPOINT_HOURS=24` (live demo toggle in Verifier UI) · `QUEUE_AGE_ALERT_SEC=30`

## `ADR-02` Amendment (Synced E2/E5)
- `gov.record.issued` commits `holder_pubkey_sha256` directly on-log.
- `POST /v1/disputes` enforces fail-closed binding against that committed hash (HTTP `403 HOLDER_KEY_UNVERIFIED` when unbound; HTTP `401 HOLDER_KEY_MISMATCH` on wrong key; zero TOFU fallback).
- *Action required outside repo:* mirror this 1-line `ADR-02` amendment into the external Google Drive Closure Doc.

## Honest Limits & Non-Guarantees (`A02`, `T14`, `T15`, `T17`, `T18`, `ADR-17`)
- **Mandatory offline wording:** *"This record matches an entry in the log as of the saved checkpoint, dated {X}. Offline, it cannot show later corrections or revocations, or that others saw the same log."*
- **`A02`:** Single-host simulated independence only.
- **`T14`:** Operator + `>=2-of-3` witness collusion can fork unmonitored verifiers.
- **`T15`:** Dual-key signing cannot prevent coerced/colluding authorized officers.
- **`T17`:** Cannot prove underlying real-world facts entered at origin were accurate.
- **`T18`:** Cannot audit records altered prior to `coverage_start_date`.
- **`ADR-17`:** `COMP-09` Record Monitor holds a prototype read-only copy of dept HMAC keys (`hmac_audit_keys.json`).
- **Exclusions:** No `EV07` Tripura granular claims; no s.65B / BSA legal-admissibility citations.

## Open External Checklist (Pre-Submission — Human Action Required)
- [ ] **`ADR-18` / `OD-01` (Team-size rule):** Confirm 2–4 member rule vs. Solo Builder eligibility with INCURSION 2027 organizers.
- [ ] **`ADR-18` / `OD-01` (R4 deadline discrepancy):** Confirm exact cutoff across `incursion.tech/universe` (01–05 Jan 2027, 10 PM IST), Unstop (25 Dec – 05 Jan), and GDG DYPIT (20–25 Dec submission / 06 Jan finalists).
- [ ] **Track 4 PDF disclosure clause:** Attach [`LICENSES.md`](LICENSES.md) (40 `uv.lock` Python deps + `package-lock.json` SPDX summary + 5 frozen dev-only `npm audit` advisory mitigations) and security/benchmark summary.
- [ ] **External Drive Closure Doc sync:** Copy the 1-line `ADR-02` amendment (`holder_pubkey_sha256`, `403 HOLDER_KEY_UNVERIFIED`) into the Drive Closure Doc.
- [ ] **Optional R4 Video (3–5 min):** Follow `docs/DEMO_RUNBOOK.md` (11 steps, incl. verbatim Demo Step 10 limits).

## Scope Status (`v0.1-proto`)
- **Included:** `E0`–`E5` complete (24-event schemas, RFC 9162 Merkle + dual-root consistency, RFC 8785 JCS, `BTL:v1` nonce commitments, C2SP `tlog-cosignature` v1.1.0, W3C VC 2.0 `eddsa-jcs-2022`, 3 mock depts + outbox, 3 witnesses, 2 monitors, offline-first PWA verifier, live E2E, `BM-01`–`BM-07` benchmark harness).
- **Deferred (`E6` Stretch — Not Built):** `FR14` QR scanner UI (`BM-07` informational sizing only), `FR15` Marathi/Hindi translation, `FR16` cross-anchoring.

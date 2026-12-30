# Bharat Trust Log (BTL) — Agent Rules (`AGENTS.md`)

> **Project:** Bharat Trust Log (BTL) · INCURSION 2027 · Sector 04: Glass Wall (`GW-4`)
> **Mode:** Prototype / synthetic demo only. Never claim legal validity, factual truth, or tamper-proofness.

## 1. Canonical Docs & Precedence
- Source docs live in `docs/` (`.docx`; export to `docs/btl/*.md` if desired).
- **Never** read or use `[ARCHIVED DUPLICATE] ... (Copy B)` files.
- Authoritative precedence for CloudEvents `type` strings and API routes: **`P3-D03`**, **`P3-D04`**, **`D2 v2`**, and **`D3 v2`** override any legacy alias in `P2-D8` (e.g., use `gov.record.issued`, `GET /v1/proofs/{event_id}`, `GET /v1/organizations/{org_id}/submission-status`).

## 2. Engineering Discipline
- **Workflow:** Explore -> Plan -> Execute. Small, verifiable slices only.
- **TDD:** Write failing tests first for crypto, schema validation, API contracts, and monitor logic.
- **Fresh Verification Rule:** Never claim "done", "fixed", or "passing" without running the exact check and showing fresh terminal output in the **same turn**. Track `TEST-01`–`TEST-40` honestly.
- **Debugging:** 4-phase root-cause debugging (reproduce -> isolate -> root cause -> verify fix). No blind retries or speculative patches.
- **Context Hygiene:** Remind the user to run `/compact` after each completed milestone (`M0`–`M8`).

## 3. Locked Stack (`ADR-01`)
- **Backend:** Python **3.12** (preferred via `uv` venv; do not silently downgrade) + FastAPI + Uvicorn + Pydantic v2 (`extra="forbid"`) + `pyca/cryptography` (Ed25519) + `rfc8785` (JCS) + `slowapi` + custom RFC 9162 Merkle tree + SQLite WAL (**separate DB file per trust zone**: `TB-1` depts, `TB-2` BTL, `TB-3` 3 witnesses + 2 monitors).
- **Frontend:** React + TypeScript + Vite + Tailwind static offline-first PWA (`@noble/ed25519` + Web Crypto API, strict CSP `connect-src 'self'`).
- **Prod Swap Target:** PostgreSQL + Go Tessera behind unchanged `/v1` OpenAPI 3.1 contract.

## 4. Locked Demo Parameters (`ADR-06`, `ADR-09`, `ADR-14`)
- `CHECKPOINT_INTERVAL_SEC=5`
- `INCLUSION_DEADLINE_SEC=60`
- `BACKDATING_WINDOW_HOURS=24` (`NORMAL` submissions older than 24h reject with HTTP `422`)
- `WITNESS_CLOCK_SKEW_SEC=300` (5 minutes)
- `MAX_PAYLOAD_BYTES=16384` (16 KB cap; max JSON depth `6`; max string length `256`; no floats; reject duplicate keys)
- `STALE_CHECKPOINT_HOURS=24` (configurable with live demo toggle)
- `QUEUE_AGE_ALERT_SEC=30` (configurable per SLA)

## 5. Hard Exclusions & Honesty Boundaries
- **NO** blockchain, tokens, or crypto-economics.
- **NO** AI approvals or automated substantive decisions.
- **NO** central PII or document database.
- **NO** real PII or live government APIs (`NF02`).
- **NO** `EV07` Tripura granular claims.
- **NO** s.65B / BSA legal-admissibility citations.
- Always disclose single-host simulated independence (`A02`).
- Always state residual limits (`T14`, `T15`, `T17`, `T18`).
- **Never** use absolute claims: "tamper-proof", "factually true", or "legally valid".
- UI must display **`SYNTHETIC DEMO ONLY`** banner and plain-language non-legal/non-truth wording.

## 6. Privacy & Secret Hygiene (`NF05`)
- Git-ignore private keys (`*.pem`, `*.key`, `keys/`), `.env*`, and SQLite databases (`*.db`, `*.db-wal`, `*.db-shm`).
- **Never** emit nonces `N`, private keys, tokens, or PII in public logs, alerts, metrics, or error bodies.
- Validate all external inputs strictly (`extra="forbid"`, size/depth/type checks, reject duplicate JSON keys).

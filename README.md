# Bharat Trust Log

**A privacy-preserving, append-only tamper-evidence layer for public records.**

> **Live Synthetic Demo:** [https://13-203-161-198.sslip.io/](https://13-203-161-198.sslip.io/)
>
> **Important Notice — Synthetic Prototype Only:** This project uses synthetic sample data only. Do **not** submit real personal information. It does **not** connect to live government APIs, does **not** use blockchain or tokens, does **not** make automated AI decisions, and does **not** claim legal validity, factual truth at the source, or immunity to tampering.

---

## Why Bharat Trust Log Exists

A digital signature on a downloaded PDF shows **who signed that file today** — not whether someone with privileged access silently edited, deleted, or backdated the record in a department database tomorrow.

Common alternatives leave gaps:
- **Database audit tables** live inside the same database and can be altered by privileged administrators.
- **Plain hashes or static QR codes** can leak predictable personal data and cannot reflect later corrections or revocations.
- **Blockchains** add heavy consensus overhead without solving citizen privacy or department control.

**Bharat Trust Log** sits *beside* existing portals rather than replacing them. It uses a non-blocking local outbox queue, keeps all personal data and documents inside the issuing department, and records only cryptographic commitments and linked history events in an independently witnessed transparency log.

---

## How It Works

```mermaid
flowchart LR
    D["Issuing Departments<br/>(Revenue · RTI · Land)<br/>Hold personal data + dual signing keys"]
    L["Transparency Log<br/>(RFC 9162 Merkle Tree)<br/>Salted SHA-256 commitments only"]
    W["Independent Oversight<br/>(3 Cosigning Witnesses +<br/>Record & Log Monitors)"]
    V["Offline Web Verifier<br/>(Citizens, Banks & Auditors)<br/>Zero login · Zero outbound calls offline"]

    D -- "Commitments + signatures<br/>(no personal data)" --> L
    L -- "Signed tree checkpoints" --> W
    W -- "Cosigned proof bundles" --> V
    D -- "Local export diff check" --> W
```

| Trust Zone | Role | Default Local Port(s) | Storage |
|---|---|---|---|
| **Issuing Departments** | Three workflow-inspired synthetic Maharashtra models: Revenue certificates, Right to Information (RTI) requests, and Mahabhumi e-Ferfar land mutations | `8201`, `8202`, `8203` | Separate SQLite database per department |
| **Transparency Log** | FastAPI service (OpenAPI 3.1) maintaining an append-only RFC 9162 Merkle tree | `8000` | Separate SQLite database |
| **Independent Oversight** | Three cosigning witness services (C2SP transparency-log cosignature v1.1.0 format), a record monitor (detects silent database edits/deletions), and a log monitor (detects split histories and dropped submissions) | `8101–8103`, `8301`, `8302` | Separate SQLite database per service |
| **Verifier Web App** | Offline-first Progressive Web App (React, TypeScript, Vite, Tailwind CSS, `@noble/ed25519`, Web Crypto API) | `4173` | No server database (local browser verification + service worker) |

> **Simulated Independence Disclosure:** In this prototype, all nine backend and oversight services run on a single host with separate processes, separate signing keys, separate auth tokens, and separate SQLite databases (write-ahead logging). A production deployment moves them to independently operated organizations backed by PostgreSQL high availability, Go `transparency-dev/tessera`, and hardware security modules.

---

## Key Features

- **Privacy by minimization:** Personal data, source documents, RTI text, and secret nonces stay inside the issuing department. Only salted SHA-256 commitments, opaque reference IDs, timestamps, and dual Ed25519 signatures enter the public log (strict schema validation, 16 KB payload cap, no unexpected fields, no floating-point numbers, duplicate JSON keys rejected).
- **Non-blocking outbox delivery:** Department issuance commits locally first and retries asynchronously via a durable outbox queue, so citizen workflows keep running even if the log is temporarily unreachable.
- **Dual-officer signing:** Issuing a record requires two distinct authorized Ed25519 keys (preparer and approver), blocking a lone insider from forging a record.
- **Linked, non-destructive history:** Records preserve full lineage (`Issued → Corrected → Revoked → Reinstated`) without overwriting prior entries, plus a parallel citizen dispute lane bound to the holder key commitment.
- **True offline verification:** Citizens, banks, and auditors verify proof bundles in the browser with no login and zero outbound network requests, including an optional local file-byte check and an amber warning when a saved checkpoint is outdated.
- **Multilingual interface:** Live switcher for **English**, **Hindi (हिन्दी)**, and **Marathi (मराठी)** across the web app.
- **Domain-specific safeguards:** Automated 30-day overdue factual timing badge for Right to Information requests (with zero reply text logged) and private keyed-hash uniqueness checks for active land parcel mutations (duplicate active parcels are rejected with HTTP `409`).
- **Sandboxed Insider Attack Lab:** Seven live, isolated attack drills against temporary databases and real signing keys (single-key forgery, silent database edit and RTI reply deletion, backdating beyond 24 hours, duplicate active land parcel, split-view log fork, dropped accepted event past 60 seconds, and revoked officer key).

---

## Quick Start (Local, No Docker Required)

**Prerequisites:** Python `3.12` with [`uv`](https://docs.astral.sh/uv/), Node.js, and Google Chrome (only needed for browser end-to-end tests).

```powershell
# Start all 9 backend/oversight services, strict-CSP web verifier, and sample data
uv run python scripts/dev_stack.py --with-pwa --seed
```

Open `http://127.0.0.1:4173` in your browser. Press `Ctrl+C` to stop all services cleanly.

### Common Commands (`Makefile`)

| Command | Description |
|---|---|
| `make dev` | Launch the full local stack with sample records |
| `make smoke` | Run a clean temporary-directory startup smoke check |
| `make test` | Run Python unit, integration, and security test suites (`pytest`) |
| `make lint` | Run Python linter checks (`ruff`) |
| `make typecheck` | Run strict static type checking (`mypy`) |
| `make web-dev` | Start the web app in development mode |
| `make web-build` | Type-check and build the production web bundle |
| `make web-test` | Run frontend unit and crypto vector tests (`vitest`) |
| `make e2e` | Run the full-stack Chrome end-to-end verification suite |
| `make bench` | Reproduce the 100,000-record verification and throughput benchmarks |
| `make demo-faults` | Run standalone CLI fault-injection and tamper-detection drills |

---

## Default Demo Parameters

| Parameter | Value | Purpose |
|---|---|---|
| Checkpoint interval | `5 seconds` | Frequency of signed Merkle tree checkpoints |
| Inclusion deadline | `60 seconds` | Maximum time promised by signed receipts before flagging a dropped event |
| Backdating window | `24 hours` | Normal submissions older than 24 hours are rejected with HTTP `422` (must be labeled as backfill) |
| Witness clock skew | `300 seconds` | Maximum tolerated clock difference for witness cosignatures |
| Maximum payload size | `16,384 bytes` | Strict JSON size cap (max depth `6`, max string length `256`) |
| Stale checkpoint threshold | `24 hours` | Triggers an amber freshness warning in offline verification (toggleable for demos) |
| Queue age alert | `30 seconds` | Flags stalled outbox submissions |

---

## Measured Performance (100,000-Record Benchmark)

Measured on a single host using SQLite write-ahead logging (full report generated locally by `make bench` at `docs/benchmarks/e5_benchmark_report.md`):

| Metric | Measured Result | Notes |
|---|---|---|
| Merkle tree tested | **100,000 leaves** | `27.0 s` full build; `164.24 ms` in-memory root recompute |
| Inclusion proof size | **17 hashes (544 bytes raw)** | Logarithmic proof growth |
| End-to-end verification (Python) | **0.565 ms** median warm (`0.946 ms` p95) | Target: `< 2,000 ms` |
| Offline verification (Node.js / browser crypto) | **6.787 ms** median warm (`9.866 ms` p95) | Over 290× faster than the 2-second target |
| Witness quorum round-trip (3 local witnesses) | **434.04 ms** median (2-of-3) | Budget: `5,000 ms` |
| Record monitor diff scan (10,000 rows) | **0.473 s** (`21,129 rows/s`) | Compares local exports against public log leaves |
| SQLite write ingestion (single-writer) | `302 ms` p95 (1 worker) / `1,425 ms` p95 (20 workers) | Production swaps SQLite for PostgreSQL HA + Go Tessera |

> **QR code sizing note:** Raw 100,000-leaf JSON proof bundles (`3,241–3,648 bytes`) exceed QR v40 binary capacity (`2,953 bytes` at low error correction). Compressed (`zlib-9`) JSON (`1,970–2,074 bytes`) fits low error correction, though reliable printed scanning would benefit from compact binary encoding or a fallback lookup URL.

---

## Deployment Notes

- **Live demo host:** Running at [https://13-203-161-198.sslip.io/](https://13-203-161-198.sslip.io/) with strict Content Security Policy headers (`connect-src 'self'`, `frame-ancestors 'none'`).
- **Container & cloud configs:** Includes `docker-compose.yml` for isolated multi-service local networking (the web app builds separately via `apps/verifier-pwa/Dockerfile`), plus `Dockerfile.railway`, `railway.json`, and `scripts/deploy_entrypoint.py` for single-container cloud deployment.
- *Note:* `docker compose up --build` was not executed on the primary Windows development machine because Docker was not installed locally.

---

## Honest Limits & Non-Guarantees

Bharat Trust Log displays the following mandatory offline verification wording:

> *"This record matches an entry in the log as of the saved checkpoint, dated {X}. Offline, it cannot show later corrections or revocations, or that others saw the same log."*

Key boundaries that any evaluator or adopter should know:
- **Single-host simulation:** All prototype backend and oversight services run on one host with separate processes, keys, and databases rather than separate organizations.
- **Origin truth:** Cryptographic logging cannot verify whether real-world facts entered when a record was first created were accurate.
- **Colluding officers:** Dual-key signing stops a lone insider, but cannot prevent two coerced or colluding authorized officers from signing a false entry (though their keys remain permanently bound to it and citizens can raise linked disputes).
- **Total oversight collusion:** If the log operator colludes with a majority of witnesses (at least 2 of 3), unmonitored offline verifiers could be shown a forked history.
- **Pre-adoption records:** Records altered before the system's coverage start date cannot be retroactively audited.
- **Prototype key placement:** In this prototype, the record monitor reads a prototype copy of department keyed-hash keys (`hmac_audit_keys.json`) to perform diff checks.

---

## Security & Third-Party Licenses

- **Dispute key binding:** Issued records commit the holder's public key hash directly on the log, and dispute submissions enforce strict verification against that committed hash (HTTP `403` when unbound, HTTP `401` on key mismatch; no trust-on-first-use fallback).
- **Secret hygiene:** Private keys, environment files, and SQLite databases are git-ignored and excluded from logs and error payloads.
- **Dependencies & licenses:** See [`LICENSES.md`](LICENSES.md) for the complete Python and frontend license inventory and advisory notes.

---

## Scope & Roadmap

- **Implemented:** Full backend and frontend prototype covering 24 structured event schemas, RFC 9162 Merkle trees and consistency proofs, canonical JSON (RFC 8785), salted nonce commitments, C2SP transparency-log cosignatures (v1.1.0), W3C Verifiable Credentials 2.0, three workflow-inspired department emulators with durable outboxes, three witnesses, two independent monitors, offline-first multilingual web verifier (English, Hindi, Marathi), sandboxed Insider Attack Lab, live Chrome end-to-end tests, and 100,000-record benchmarking.
- **Future work (not yet built):** Built-in camera QR scanner UI, cross-anchoring checkpoints to external public witnesses, multi-organization witness hosting, PostgreSQL high availability, Go Tessera log backend, and hardware security module key custody.

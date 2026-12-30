# Bharat Trust Log (BTL) — Phase E5.3 Benchmark Report (`BM-01`–`BM-07`, `TEST-26`)

> **Mode:** `SYNTHETIC DEMO ONLY` · **Caveat:** Single-host SQLite WAL measurements only (simulated independence `A02`). Production swaps SQLite WAL for PostgreSQL HA + Go `transparency-dev/tessera` behind the unchanged `/v1` OpenAPI 3.1 contract (`ADR-01` / `ADR-16`). Temporary 100k-leaf `.db` files were deleted immediately after measurement.

## Hardware & Runtime Header (Auto-Captured)

| Field | Value |
|---|---|
| CPU Model | `13th Gen Intel(R) Core(TM) i5-13450HX` |
| Logical Cores | `16` |
| Host RAM | `23.71 GB` |
| Disk Type | `SSD` |
| OS Version | `Windows-11-10.0.26300-SP0` |
| Environment | `Native Windows (non-WSL2)` |
| Python Version | `3.12.11` |
| Node.js Version | `v24.15.0` |
| Git Commit SHA | `236ef0261887a7aafe0b69c95bda52efaf1ee49c` |
| Measured At (UTC) | `2026-12-30T07:08:06.922320Z` |
| Sample Counts | Cold `N=10` / Warm `N=200` (Python verify), `N=100` (Node `@noble/ed25519`), 3-run median (in-memory root rebuild), `N=20` (witness RTT) |

## Summary Results

### `BM-01` (`TEST-26` / `FR13`) — 100,000-Leaf Tree Build & End-to-End Single Verify
- **Leaves:** `100,000` synthetic canonical envelopes (`102.71 MB` raw bytes)
- **SQLite WAL DB size:** `139.19 MB` (deleted post-run)
- **Full build (Merkle + SQLite WAL inserts):** `27.0 s`
- **In-memory root recompute (3-run median):** `164.24 ms`
- **Inclusion proof size:** `17` hashes (`544 B` raw)
- **End-to-end single verify (`BTL:v1` + VC 2.0 + RFC 9162 + 2-of-3 C2SP):** cold `p50=0.857 ms`, warm `p50=0.565 ms`, `p95=0.946 ms`, `p99=0.992 ms` — **PASS (< 2,000 ms)**

### `BM-02` — RFC 9162 Dual-Root Consistency Proof Jumps (`<= 34` hashes)

| Jump | Hashes | Raw Bytes | Compute p50 (ms) | Verify p50 (ms) | Verify p95 (ms) |
|---|---:|---:|---:|---:|---:|
| `1 -> 100,000` | `17` | `544` | `0.013` | `0.017` | `0.018` |
| `50,000 -> 100,000` | `14` | `448` | `0.012` | `0.018` | `0.026` |
| `99,999 -> 100,000` | `11` | `352` | `0.004` | `0.019` | `0.03` |

### `BM-03` — Offline Client Verify (`@noble/ed25519` + Web Crypto in Node)
- **Built PWA JS bundle:** `318.16 KiB` (`325.8 kB`) raw / `96.94 KiB` gzipped

| Bundle Tree Size | Cold (ms) | Warm p50 (ms) | Warm p95 (ms) | Warm p99 (ms) |
|---|---:|---:|---:|---:|
| `1k` leaves | `47.13` | `6.985` | `9.45` | `10.832` |
| `100k` leaves | `8.916` | `6.787` | `9.866` | `10.562` |

### `BM-04` — `POST /v1/events` Ingestion Latency (SQLite WAL vs. `ADR-16` Prod Guide `p95 250–500 ms`)
> *Note:* Measured with unpooled `httpx.post` per request over Windows loopback TCP + single-writer SQLite WAL `BEGIN IMMEDIATE` (no connection pooling; see `ADR-16` for PostgreSQL HA prod target).

| Concurrent Workers | Requests | OK | Errors | Events/sec | p50 (ms) | p95 (ms) | p99 (ms) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| `1` | `60` | `60` | `0` | `3.6` | `273.87` | `302.39` | `310.49` |
| `5` | `100` | `100` | `0` | `9.5` | `519.15` | `546.25` | `555.15` |
| `20` | `120` | `120` | `0` | `15.4` | `1256.22` | `1424.95` | `1461.05` |

### `BM-05` — Witness Quorum Cosign Round-Trip (3 Local Witnesses vs. `CHECKPOINT_INTERVAL_SEC=5`)
- **Samples:** `20` sequential extending checkpoints
- **2-of-3 quorum:** `p50=434.04 ms`, `p95=470.14 ms` (budget: `5000 ms`)
- **3-of-3 quorum:** `p50=438.43 ms`, `p95=472.04 ms` (budget: `5000 ms`)

### `BM-06` — `COMP-09` Record Monitor Diff Scan (Exported Rows + Nonces vs. Public Leaves)

| Exported Rows | Status | Alerts | Diff Time (s) | Rows/sec | Peak RSS (MB) |
|---:|---|---:|---:|---:|---:|
| `1,000` | `OK` | `0` | `0.047` | `21393` | `122.9` |
| `10,000` | `OK` | `0` | `0.473` | `21129` | `146.6` |
> *Note:* `100k` row `COMP-09` scan was omitted from this automated pass to keep benchmark runtime bounded; measured `1k` and `10k` rates above extrapolate linearly for Python in-memory diffing.

### `BM-07` — Informational Printed QR Payload Sizing (`FR14` E6 Stretch — No QR UI Built)
- **QR v40 binary max (ECC L):** `2,953 B`
- **100k `DM-12` bundle (without `record_doc`):** raw `3,241 B` (fits: `False`), zlib-9 `1,970 B` (fits: `True`), gzip-9 `1,982 B`
- **100k `DM-12` bundle (with `record_doc`):** raw `3,648 B` (fits: `False`), zlib-9 `2,074 B` (fits: `True`), gzip-9 `2,086 B`
- **Feasibility finding (`ADR-11`):** Raw JSON `DM-12` (`3,241–3,648 B`) exceeds QR v40 binary max (`2,953 B` at ECC L); `zlib-9` compressed JSON (`1,970–2,074 B`) technically fits ECC L, though reliable printed scanning at lower QR density / higher ECC still favors compact binary CBOR/base45 or a fallback URL in `E6`.

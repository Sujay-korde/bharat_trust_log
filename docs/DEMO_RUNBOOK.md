# Bharat Trust Log (BTL) — 11-Step Demo Runbook (`D6 v2`)

> **INCURSION 2027 · Sector 04: Glass Wall (`GW-4`) · Release `v0.1-proto`**
> **SYNTHETIC DEMO ONLY — DO NOT SUBMIT REAL PII.**
> Never claim *"tamper-proof"*, *"factually true"*, or *"legally valid"*. Never cite `EV07` Tripura findings or s.65B / BSA legal admissibility.

## Pre-Demo Launch (Native, Zero Docker Required)

```powershell
# PowerShell (from repo root)
uv run python scripts/dev_stack.py --with-pwa --seed
# Wait for: "All 9 BTL services ready" -> open http://127.0.0.1:4173
```

*(POSIX / Makefile equivalent: `make dev`)*

| Service | Loopback URL | Trust Zone / DB |
|---|---|---|
| TB-4 Verifier PWA Gateway | `http://127.0.0.1:4173` | Static `dist/` + strict CSP + `/api/*` proxies |
| TB-2 BTL Core | `http://127.0.0.1:8000` | `tb2-btl.db` (checkpoints every `5s`) |
| TB-3 Witnesses (x3) | `http://127.0.0.1:8101..8103` | `tb3-witness-{1,2,3}.db` (`2-of-3` C2SP quorum) |
| TB-1 MH Revenue / RTI / Land | `http://127.0.0.1:8201..8203` | `tb1-rev.db`, `tb1-rti.db`, `tb1-land.db` |
| TB-3 Record Monitor / Log Monitor | `http://127.0.0.1:8301..8302` | `tb3-record-monitor.db`, `tb3-log-monitor.db` |

> **Important Note on `pinnedKeys.json`:** If you generate brand-new keys locally, copy `keys/pinnedKeys.json` to `apps/verifier-pwa/src/config/pinnedKeys.json` and run `cd apps/verifier-pwa && npm run build` so the static PWA pins match the running stack. (The automated `tests/e2e/pw_live_e2e.py` does this automatically into a temporary directory without mutating the repo.)

---

## 3–5 Minute Video Pacing Guide

| Segment | Demo Steps | Target Time | Visual Anchor |
|---|---|---:|---|
| 1. Setup & Issuance | Step 1 | `0:30` | Demo Console → 3 mock depts `Ready`, issue Income cert, wait `Included` |
| 2. Offline Proof & Fail-Closed | Steps 2–3 | `0:50` | DevTools **Offline** → `MATCH_BOUNDED` + `0` requests; tampered/1-of-3 fail closed |
| 3. Tamper & Backdating Detection | Steps 4–6 | `0:50` | Oversight & Monitors → `tampered`, `deleted`, `422` backdate reject & DB `backdated` |
| 4. Lineage & Insider Faults | Steps 7–9 | `1:10` | `v1 (Superseded) → v2 → Revoked → Reinstated`; `split_view_detected` & `receipt_timeout_60s`; key rotation/revocation `Suspect` |
| 5. Honest Limits (Mandatory) | **Step 10** | `0:35` | **Honest Limits** tab → read `A02`, `T14`, `T15`, `T17`, `T18` + `COMP-09` HMAC copy verbatim |
| 6. Should/Could Wrap-up | Step 11 | `0:25` | `BM-01` 100k-leaf result, dispute badge, `RTI_overdue_30d`, `BM-07` QR sizing note |
| **Total** | **11 Steps** | **`4:20`** | Fits comfortably inside **3–5 minutes** |

---

## Exact 11-Step Script (Aligned to `D6 v2`)

### Step 1 — Issue Synthetic W3C VC 2.0 Records Across 3 Departments
- Open `http://127.0.0.1:4173` → **Demo Console** tab → click **Check Local Services** (confirm `TB-2 Core`, `TB-1 MH Revenue`, `TB-1 RTI`, `TB-1 Land` are all `Ready`).
- Click **Issue Certificate (TB-1)** (MH Revenue Income Certificate, `NORMAL`).
- Point out instant local commit (`Pending` in outbox) even before TB-2 checkpointing, two distinct officer signatures (`preparer` + `approver`), and signed inclusion receipt (`<= 60s`).
- Wait `~5s`, click **Get DM-12 Bundle**, and copy the JSON. *(RTI & Land seeded fixtures are already pre-populated by `--seed`.)*

### Step 2 — Verify One Certificate Offline (Zero Network Calls)
- Open Chrome DevTools → **Network** tab → toggle **Offline**.
- Switch to **Verify Proof Bundle** tab → confirm keyset dropdown says **Live Demo Pinned Keys** (no amber test-vector badge).
- Paste the copied `DM-12` bundle → click **Verify Bundle Offline**.
- Point out:
  - Emerald headline: **`Cryptographic Match — Included as of Saved Checkpoint`**
  - `0` outbound requests in DevTools Network tab
  - `coverage_start_date`, `submission_class` (`NORMAL`), checkpoint age, and **3 distinct verified witnesses**
  - **Verbatim mandatory offline wording:**
    > *"This record matches an entry in the log as of the saved checkpoint, dated `{X}`. Offline, it cannot show later corrections or revocations, or that others saw the same log."*
- Toggle **Simulate Stale Checkpoint (>24h)** → confirm amber **`MATCH_STALE`** warning appears with zero network calls.

### Step 3 — Single-Key Issuance & Off-Log Fail-Closed Rejection
- Click **Try Tampered Bundle**, **Try Unlogged / Missing Proof**, and **Try 1-of-3 Witness Bundle**.
- Highlight the **amber Test Vector Keyset badge** (*"Test Vector Keyset — Not Live Trust Anchor"*) when previewing bundled samples.
- Confirm every negative case fails closed with Crimson **`Not Verified — No Proof, Not Genuine`**.
- *(Optional CLI proof for 1-key / duplicate-key `422` rejection:)* `uv run pytest tests/integration/test_e2_2_domain_pipeline.py -k "single_key or duplicate_role" -v`.

### Step 4 — Edit Department DB → Record Monitor Detects Tampering (`FS-08`)
- Run automated drill summary or trigger live DB edit on `data/tb1-rev.db`:
  ```powershell
  uv run python scripts/simulate_faults.py --drill FS-08
  ```
- Open **Oversight & Monitors** tab → click **Refresh Monitors** (shows `tampered`, `deleted`, `unlogged`, `backdated`, `wrong_hmac_tag` alert codes; zero nonce `N` or PII exposed).

### Step 5 — Delete RTI Reply → Logged Proof Survives (`TEST-22`)
- Confirm from `FS-08` output (above) that deleting an `RTI_RESPONSE_ISSUED` row inside `tb1-rti.db` triggers the **`deleted`** alert while the public log stores zero RTI question or reply text.

### Step 6 — Backdated `NORMAL` (>24h) Rejected `422` & DB Backdate Alert (`TEST-14`, `TEST-33`)
- Explain the 3-timestamp rule (`decision_time`, `submission_time`, `accepted_at`) and 24-hour window (`BACKDATING_WINDOW_HOURS=24`):
  - `NORMAL` older than 24h returns **HTTP `422`**.
  - Historical entries declared honestly as `LATE_SUBMISSION` or `BACKFILL` are accepted with an **amber badge**.
  - Silent DB-level backdating is caught by `COMP-09` emitting **`backdated`** (demonstrated in `FS-08`).

### Step 7 — Correction, Revocation & Reinstatement Lineage (`FS-12`, `ADR-09`)
- Reconnect DevTools online → on **Verify Proof Bundle** tab click **Check Latest Status & Lineage Online**.
- Show linked immutable lineage (`v1 (Superseded) → v2 (Superseded) → Revoked → Reinstated` on seeded `urn:btl:seed:rev-01`, or live revocation flipping a previously `MATCH_BOUNDED` offline cert to Crimson **`Revoked`**). Nothing is ever overwritten.

### Step 8 — Dishonest Operator Fork & Dropped-Event Receipt (`FS-06`, `FS-03`)
- Run the isolated fault drills:
  ```powershell
  uv run python scripts/simulate_faults.py --drill FS-06
  uv run python scripts/simulate_faults.py --drill FS-03
  ```
- Point out:
  - **`FS-06`:** Honest 2-of-3 witnesses refuse non-extending/forked root (`409`); `COMP-10` raises **`split_view_detected`**.
  - **`FS-03`:** Accepted event suppressed past 60s triggers **`receipt_timeout_60s`**; the caller's signed receipt proves omission.
  - **`FS-07` / `FS-04` / `FS-05`:** Clock skew `+360s` rejected (`422`); 1 witness down survives `2-of-3`; 2 witnesses down stalls fail-closed.

### Step 9 — Issuer Key Rotation & Log-Position Revocation (`TEST-21`, `TEST-31`)
- Run:
  ```powershell
  uv run pytest tests/integration/test_e2_2_domain_pipeline.py -k "rotate or compromise" -v
  ```
- Explain: post-revocation signing fails (`403`), while pre-revocation records remain verifiable — with entries at or after `compromise_start_index` flagged amber **`Suspect Key Window`** (`ADR-04`).

### Step 10 — Mandatory Honest Limits (Read Verbatim — Do NOT Skip!)
Click the **Honest Limits** tab and state every limit openly:

1. **`A02` — Simulated Single-Host Independence:** All `TB-1` departments, `TB-2` log operator, and `TB-3` witnesses/monitors run as separate processes with separate SQLite WAL databases on one host for demonstration only. Production requires independently operated organizations across separate trust/cloud domains.
2. **`T14` — Total Collusion Residual Limit:** If the log operator AND a quorum of witnesses (`>=2-of-3`) collude simultaneously, they can present conflicting histories to unmonitored verifiers until an independent monitor or citizen compares checkpoints.
3. **`T15` — Coerced or Colluding Authorized Officer Pair:** Dual-key signing (`preparer` + `approver`) raises the bar against a single rogue account, but cannot stop two authorized officers who collude or are coerced.
4. **`T17` — Origin Truth Boundary:** A cryptographic match proves a record matches a signed entry committed at a point in time. It **cannot** prove whether the underlying real-world facts entered at origin by authorized officers were accurate.
5. **`T18` — Pre-Adoption History Boundary:** Records modified before an organization's `coverage_start_date` cannot be cryptographically audited retrospectively; later entries are explicitly labeled `BACKFILL` or `LATE_SUBMISSION`.
6. **`ADR-17` — `COMP-09` Prototype HMAC Audit Key Copy:** In this prototype, Record Monitor (`COMP-09`) holds a read-only copy of per-department HMAC secrets (`hmac_audit_keys.json`) to detect `wrong_hmac_tag` drift; production requires isolated HSM/audit-enclave custody.
7. **Non-Scope Reminder:** Zero `EV07` Tripura granular claims, zero Indian Evidence Act s.65B / BSA legal-admissibility claims, zero blockchain/tokens, zero central PII database, zero AI approvals.

### Step 11 — Should / Could Summary (Measured Honestly)
- **`BM-01` / `TEST-26` (100k-leaf benchmark):** Share exact measured numbers & hardware header from `docs/benchmarks/e5_benchmark_report.md`.
- **Holder Dispute (`FR22` / `TEST-25`):** Show **Demo Console → Submit Signed Dispute** (`holder_pubkey_sha256`-bound; `403 HOLDER_KEY_UNVERIFIED` fail-closed per amended `ADR-02`) appearing as `Dispute: Dispute Open` beside the record without mutating record state.
- **RTI 30-Day Deadline Flag (`TEST-23`):** Point out seeded `urn:btl:seed:rti-03` flagged factually as `RTI_overdue_30d` (no guilt or legal conclusion implied).
- **E6 Stretch Status (Not Built in `v0.1-proto`):** `FR14` printed QR UI (`BM-07` sizing report published only), `FR15` Marathi/Hindi translation, and `FR16` cross-anchoring are explicitly deferred to `E6`.

---

## Mandatory Offline Wording (Exact Copy)

> *"This record matches an entry in the log as of the saved checkpoint, dated {X}. Offline, it cannot show later corrections or revocations, or that others saw the same log."*

# Third-Party Licenses & Supply-Chain Inventory (`LICENSES.md`)

> Maintained for **INCURSION 2027 · Track 4 compliance**. All external agent skills were selectively installed/copied (never `--all`) and statically scanned before activation.

## External Agent Skills (`.agents/skills/` & `.agents/agents/`)

| Skill / Asset | Source Repository | License | Notes |
|---|---|---|---|
| `spec-driven-development` | `https://github.com/addyosmani/agent-skills` | MIT License (© 2025 Addy Osmani) | Instruction-only markdown |
| `constraint-driven-development` | `https://github.com/addyosmani/agent-skills` | MIT License (© 2025 Addy Osmani) | Includes `scripts/quality-gate.mjs` (local check, no network/secrets) |
| `planning-and-task-breakdown` | `https://github.com/addyosmani/agent-skills` | MIT License (© 2025 Addy Osmani) | Instruction-only markdown |
| `incremental-implementation` | `https://github.com/addyosmani/agent-skills` | MIT License (© 2025 Addy Osmani) | Instruction-only markdown |
| `test-driven-development` | `https://github.com/addyosmani/agent-skills` | MIT License (© 2025 Addy Osmani) | Instruction-only markdown |
| `debugging-and-error-recovery` | `https://github.com/addyosmani/agent-skills` | MIT License (© 2025 Addy Osmani) | Instruction-only markdown |
| `code-review-and-quality` | `https://github.com/addyosmani/agent-skills` | MIT License (© 2025 Addy Osmani) | Instruction-only markdown |
| `agents/security-auditor.md` | `https://github.com/addyosmani/agent-skills` | MIT License (© 2025 Addy Osmani) | Stored in `.agents/agents/security-auditor.md` |
| `api-design-principles` | `@rmyndharis/antigravity-skills` (npm) | See upstream package license | Includes `assets/rest-api-template.py` (clean template) |
| `backend-architect` | `@rmyndharis/antigravity-skills` (npm) | See upstream package license | Instruction-only markdown |
| `python-development-python-scaffold` | `@rmyndharis/antigravity-skills` (npm) | See upstream package license | Instruction-only markdown |
| `security-auditor` | `@rmyndharis/antigravity-skills` (npm) | See upstream package license | Instruction-only markdown |
| `security-scanning-security-hardening` | `@rmyndharis/antigravity-skills` (npm) | See upstream package license | Instruction-only markdown |
| `requirements-scoping` | `https://github.com/proyecto26/system-design-skills` | MIT License (© 2026 Proyecto 26) | Instruction-only markdown |
| `back-of-the-envelope` | `https://github.com/proyecto26/system-design-skills` | MIT License (© 2026 Proyecto 26) | Includes `scripts/botec.py` & `test_botec.py` (pure math, no network/secrets) |
| `resilience-failure` | `https://github.com/proyecto26/system-design-skills` | MIT License (© 2026 Proyecto 26) | Instruction-only markdown |
| `system-design` | `https://github.com/proyecto26/system-design-skills` | MIT License (© 2026 Proyecto 26) | Instruction-only markdown |
| `ui-ux-pro-max` | `https://github.com/nextlevelbuilder/ui-ux-pro-max-skill` | MIT License (© 2024 Next Level Builder) | Local data & Python search helpers; see scan summary below |

## Project-Local BTL Skills (Author-Created, Instruction-Only)

| Skill | Location | License |
|---|---|---|
| `btl-crypto-check` | `.agents/skills/btl-crypto-check/SKILL.md` | Project repository |
| `btl-security-auth-review` | `.agents/skills/btl-security-auth-review/SKILL.md` | Project repository |
| `btl-civic-ui-ux` | `.agents/skills/btl-civic-ui-ux/SKILL.md` | Project repository |
| `btl-verify-gate` | `.agents/skills/btl-verify-gate/SKILL.md` | Project repository |

## Python Runtime & Dev Dependencies (`pyproject.toml`, Stage E0)

| Package | Version (`.venv` Py 3.12) | Scope | License (SPDX) | Role |
|---|---|---|---|---|
| `bharat-trust-log` | `0.1.0` | Project | Prototype repository (see `LICENSE` / team rules) | This BTL monorepo package |
| `pydantic` | `2.14.4` (`>=2.7,<3.0`) | Runtime | `MIT` | Strict `extra="forbid"` CloudEvents v1.0 & 24-event schemas, Draft 2020-12 export |
| `pydantic-core` | `2.50.5` | Runtime (transitive) | `MIT` | Pydantic v2 validation engine |
| `annotated-types` | `0.9.0` | Runtime (transitive) | `MIT` | Type constraint metadata |
| `typing-extensions` | `4.16.0` | Runtime (transitive) | `PSF-2.0` | Typing backports/helpers |
| `typing-inspection` | `0.4.5` | Runtime (transitive) | `MIT` | Runtime typing introspection |
| `cryptography` | `51.0.1` (`>=42.0`) | Runtime | `Apache-2.0 OR BSD-3-Clause` | Ed25519 signing/verification, HMAC-SHA256, SHA-256 |
| `cffi` | `2.1.1` | Runtime (transitive) | `MIT` | C FFI bindings for `cryptography` |
| `pycparser` | `3.12` | Runtime (transitive) | `BSD-3-Clause` | C parser for `cffi` |
| `rfc8785` | `0.1.4` (`>=0.1.4,<1.0`) | Runtime | `Apache-2.0` | Trail of Bits RFC 8785 JSON Canonicalization Scheme (JCS) |
| `fastapi` | `0.170.4` (`>=0.115,<1.0`) | Runtime (E2.3) | `MIT` | TB-2 OpenAPI 3.1 HTTP API framework |
| `starlette` | `1.11.2` | Runtime (transitive) | `BSD-3-Clause` | ASGI framework underpinning FastAPI |
| `annotated-doc` | `0.0.7` | Runtime (transitive) | `MIT` | FastAPI documentation annotations |
| `anyio` | `4.17.0` | Runtime (transitive) | `MIT` | Async concurrency layer |
| `uvicorn` | `0.58.0` (`>=0.30,<1.0`) | Runtime (E2.3) | `BSD-3-Clause` | ASGI HTTP server |
| `click` | `8.5.1` | Runtime (transitive) | `BSD-3-Clause` | Uvicorn CLI parser |
| `h11` | `0.16.0` | Runtime (transitive) | `MIT` | HTTP/1.1 protocol library |
| `slowapi` | `0.1.10` (`>=0.1.9,<1.0`) | Runtime (E2.3) | `MIT` | Token-bucket rate limiting (`429 RATE_LIMITED`) |
| `limits` | `5.8.0` | Runtime (transitive) | `MIT` | Rate-limit storage/window engine for `slowapi` |
| `deprecated` | `3.0.1` | Runtime (transitive) | `MIT` | Support dependency for `limits` |
| `wrapt` | `2.5.2` | Runtime (transitive) | `BSD-2-Clause` | Support dependency for `deprecated` |
| `opentelemetry-api` | `1.46.2` | Runtime (transitive) | `Apache-2.0` | FastAPI telemetry API hook (no exporter configured) |
| `httpx` | `0.29.0` (`>=0.27,<1.0`) | Dev/Test (E2.3) | `BSD-3-Clause` | Async ASGI test client |
| `httpcore` | `1.0.9` | Dev/Test (transitive) | `BSD-3-Clause` | HTTP transport for `httpx` |
| `idna` | `3.22` | Dev/Test (transitive) | `BSD-3-Clause` | Internationalized domain support for `httpx` |
| `certifi` | `2026.11.20` | Dev/Test (transitive) | `MPL-2.0` | Root CA bundle for `httpx` |
| `pytest` | `9.2.0` | Dev | `MIT` | Test runner |
| `hypothesis` | `6.179.0` | Dev | `MPL-2.0` | Property-based fuzz testing |
| `ruff` | `0.17.8` | Dev | `MIT` | Linter & static hygiene checks |
| `mypy` | `2.5.0` | Dev | `MIT` | Strict static type checker |
| `iniconfig` | `2.3.1` | Dev (transitive) | `MIT` | Pytest INI config parser |
| `packaging` | `26.4` | Runtime/Dev (transitive) | `Apache-2.0 OR BSD-2-Clause` | Version/specifier parsing for `limits` & `pytest` |
| `pluggy` | `1.7.0` | Dev (transitive) | `MIT` | Pytest plugin hook engine |
| `pygments` | `2.21.1` | Dev (transitive) | `BSD-2-Clause` | Pytest traceback formatting |
| `colorama` | `0.4.6` | Dev (transitive, Windows) | `BSD-3-Clause` | Terminal ANSI support on Windows |
| `sortedcontainers` | `2.4.0` | Dev (transitive) | `Apache-2.0` | Support dependency for `hypothesis` |
| `pathspec` | `1.1.1` | Dev (transitive) | `MPL-2.0` | Path matching for `mypy` |
| `mypy-extensions` | `1.2.0` | Dev (transitive) | `MIT` | Type extensions for `mypy` |
| `librt` | `0.17.0` | Dev (transitive) | `MIT` | Support runtime for `mypy` |
| `ast-serialize` | `0.13.1` | Dev (transitive) | `MIT` | AST serialization helper for `mypy` |

> *E5 Verification-Only Tooling (not in `uv.lock` runtime):* `playwright==1.66.1` (`Apache-2.0`) + `greenlet==3.5.6` (`MIT`) installed in local `.venv` only for Stage E5.1 live Chrome E2E (`tests/e2e/pw_live_e2e.py`, reuses system Chrome, zero Chromium download). `bandit` (`Apache-2.0`) and `pip-audit` (`Apache-2.0`) executed ephemerally via `uvx` (`pip-audit`: 0 known vulnerabilities in `uv.lock` runtime deps).

## Frontend Runtime & Dev Dependencies (`apps/verifier-pwa/package.json`, Stage E4)

| Package | Version (`package-lock.json`) | Scope | License (SPDX) | Role |
|---|---|---|---|---|
| `@noble/ed25519` | `3.3.0` | Runtime | `MIT` | Pure-JS Ed25519 signature verification (Web Crypto SHA-512 via `verifyAsync`) |
| `react` | `19.3.1` | Runtime | `MIT` | Offline-first PWA UI library |
| `react-dom` | `19.3.1` | Runtime | `MIT` | DOM renderer for React |
| `scheduler` | `0.28.0` | Runtime (transitive) | `MIT` | Cooperative scheduler required by `react-dom` |
| `tailwindcss` | `4.3.5` | Dev/Build | `MIT` | Utility-first CSS framework (civic non-purple design tokens) |
| `@tailwindcss/vite` | `4.3.5` | Dev/Build | `MIT` | Vite integration plugin for Tailwind CSS v4 |
| `vite` | `6.4.6` | Dev/Build | `MIT` | Static bundler, dev/preview same-origin proxies & custom local-only `sw.js` plugin |
| `@vitejs/plugin-react` | `4.7.0` | Dev/Build | `MIT` | React JSX/Fast Refresh Vite plugin |
| `typescript` | `5.9.3` | Dev/Build | `Apache-2.0` | Strict TypeScript compiler (`tsc --noEmit`) |
| `vitest` | `3.2.7` | Dev/Test | `MIT` | Unit & golden-vector parity test runner |
| `jsdom` | `26.1.0` | Dev/Test | `MIT` | DOM environment for component tests |
| `@testing-library/react` | `16.3.3` | Dev/Test | `MIT` | React UI behavioral testing (fail-closed & offline wording tests) |
| `@testing-library/jest-dom` | `6.9.1` | Dev/Test | `MIT` | DOM assertion matchers for Vitest |
| `@types/node` | `22.20.8` | Dev | `MIT` | Node.js type definitions for build/vector tests |
| `@types/react` | `19.3.4` | Dev | `MIT` | TypeScript types for React |
| `@types/react-dom` | `19.3.0` | Dev | `MIT` | TypeScript types for React DOM |

> *Note:* Instead of adding `vite-plugin-pwa` (+150 transitive Workbox packages), `apps/verifier-pwa/vite.config.ts` emits a minimal self-contained `dist/sw.js` precaching ONLY local build output assets (zero external runtime dependencies or network requests).

### `package-lock.json` SPDX Summary & E5 `npm audit` Dev-Advisory Mitigation (2026-12-30)
- **Production runtime (`npm audit --omit=dev`):** `4` packages (`@noble/ed25519`, `react`, `react-dom`, `scheduler`) — **100% `MIT`**, **0 vulnerabilities** (`EXIT=0`).
- **Dev/build/test tree:** `251` packages (`217 MIT`, `12 MPL-2.0`, `8 ISC`, `6 Apache-2.0`, `2 BSD-2-Clause`, `2 BSD-3-Clause`, `1 MIT-0`, `1 0BSD`, `1 CC-BY-4.0`, `1 BlueOak-1.0.0`) — zero copyleft (`GPL`/`AGPL`) licenses.
- **Dev-only `npm audit` advisories (5 total: 1 moderate, 2 high, 2 critical — frozen for `v0.1-proto`, NOT shipped in `dist/`):**
  - `@vitest/mocker` (`moderate`, via `vitest`): `GHSA-82fw-gwwq-j7x9` (CWE-22), `GHSA-qxg6-89mg-rqv8` (CWE-94/116/306) — test mock server only; fix requires `vitest@5.1.2` (major).
  - `tinypool` (`critical`, via `vitest`): `GHSA-5gmw-xhrv-c9v3` (CWE-1321), `GHSA-85c8-ppgw-ccpr` (CWE-94/1321) — local Vitest worker pool only; fix requires `vitest@5.1.2` (major).
  - `vitest` (`critical`, direct devDep): aggregates `@vitest/mocker` + `tinypool` + `GHSA-82fw-gwwq-j7x9` — never executes in browser/runtime `dist/`; fix requires `vitest@5.1.2` (major).
  - `parse5` (`high`, via `jsdom`): `GHSA-wp8c-jm64-5g84` (CWE-248 DoS) — local jsdom HTML parser in Vitest only; fix requires `jsdom@31.3.0` (major).
  - `jsdom` (`high`, direct devDep): via `parse5` — never executes in browser/runtime `dist/`; fix requires `jsdom@31.3.0` (major).
  - **Mitigation decision:** Kept frozen at `vitest@3.2.7` / `jsdom@26.1.0` for `v0.1-proto` (user approved); none of these packages are bundled into `apps/verifier-pwa/dist/`, and tests only parse trusted local synthetic fixtures. Revisit major upgrades post-R4 (`M6`).

## Security & Supply-Chain Inspection Summary (2026-12-29)
- Scanned all `*.sh`, `*.ps1`, `*.py`, `*.js`, `*.mjs`, `*.ts`, `*.bat`, `*.cmd` files in `.agents/skills/`.
- **Non-test scripts checked:** `rest-api-template.py`, `botec.py`, `quality-gate.mjs`, `core.py`, `design_system.py`, `preview.py`, `reasoning_contract.py`, `search.py`, `validate_data.py`.
- **Findings:** Zero `curl | bash` installers, zero outbound HTTP/network calls (`requests`/`httpx`/`fetch`/`axios`/`urllib.request`), zero `subprocess`/`os.system`/`eval`/`exec`, and zero API key reads.
  - `ui-ux-pro-max/scripts/design_system.py:977`: reads `os.environ.get('COLORTERM', '')` for ANSI terminal colors.
  - `ui-ux-pro-max/scripts/validate_data.py:29`: imports `urllib.parse` only (`parse_qs`, `quote_plus`, `urlsplit`) for URL string validation.
  - Unit tests under `ui-ux-pro-max/scripts/tests/` use `subprocess.run` strictly to invoke local CLI scripts and test an error message mentioning `GOOGLE_FONTS_API_KEY`.

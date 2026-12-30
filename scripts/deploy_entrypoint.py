"""Container entrypoint for deploying the complete synthetic BTL demo stack on Railway.

Runs all 9 isolated backend/oversight Uvicorn services on internal loopback ports
(separate SQLite WAL files + separate keys/tokens per trust zone, A02 simulated
independence) plus the strict-CSP static PWA & /api/* gateway bound to 0.0.0.0:$PORT.

Fresh synthetic keys are generated at runtime inside BTL_WORK_DIR (never baked into
the Docker image or committed to git), and the PWA is built once against the matching
public-only pinnedKeys.json if dist/ has not yet been built for this runtime dir.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import threading
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.dev_stack import NativeBtlStack  # noqa: E402


def _ensure_pwa_built(pinned_keys_path: Path, out_dir: Path) -> None:
    if (out_dir / "index.html").exists() and (out_dir / "sw.js").exists():
        print(f"[DEPLOY] Reusing existing PWA build at {out_dir}")
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["BTL_PINNED_KEYS_OVERRIDE"] = str(pinned_keys_path)
    npm_cmd = shutil.which("npm") or "npm"
    print(f"[DEPLOY] Building PWA into {out_dir} synced to runtime pinnedKeys.json...")
    res = subprocess.run(  # noqa: S603
        [npm_cmd, "exec", "vite", "--", "build", "--outDir", str(out_dir), "--emptyOutDir"],
        cwd=str(REPO_ROOT / "apps" / "verifier-pwa"),
        env=env,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"PWA build failed with exit code {res.returncode}")


def main() -> int:
    work_dir = Path(os.environ.get("BTL_WORK_DIR", "/tmp/btl-runtime")).resolve()  # noqa: S108
    pwa_port = int(os.environ.get("PORT", "4173"))
    pwa_host = os.environ.get("BTL_PWA_HOST", "0.0.0.0")  # noqa: S104
    pwa_dist = work_dir / "pwa-dist"

    stack = NativeBtlStack(work_dir, ephemeral_ports=False, enable_loops=True)
    stop_event = threading.Event()

    def _handle_sig(_sig: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    try:
        stack.prepare_keys_and_core()
        pinned_keys_path = work_dir / "keys" / "pinnedKeys.json"
        _ensure_pwa_built(pinned_keys_path, pwa_dist)

        stack.start_all(pwa_dist=pwa_dist, pwa_port=pwa_port, pwa_host=pwa_host)
        seeded = stack.seed()
        print(
            f"[DEPLOY READY] BTL complete synthetic demo listening on {pwa_host}:{pwa_port} "
            f"(seeded={seeded}, A02 single-host simulated independence)"
        )
        sys.stdout.flush()
        while not stop_event.wait(0.5):
            pass
        return 0
    finally:
        stack.stop_all()
        print("[DEPLOY] All BTL services stopped cleanly.")


if __name__ == "__main__":
    raise SystemExit(main())

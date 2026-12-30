import React, { useCallback, useEffect, useState } from "react";
import { useI18n } from "../i18n/I18nContext";
import { demoFetch } from "../lib/demoSession";

interface LabDrillSummary {
  drill_id: string;
  title: string;
  expected_proof: string;
}

interface LabDrillResult {
  drill_id: string;
  title: string;
  passed: boolean;
  http_status: number;
  error_code?: string;
  attack_attempted: string;
  legacy_blind_spot: string;
  btl_response: string;
  proof: Record<string, unknown>;
}

const FALLBACK_DRILL_COUNT = 7;

export const InsiderAttackLab: React.FC = () => {
  const { t } = useI18n();
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [drills, setDrills] = useState<LabDrillSummary[]>([]);
  const [results, setResults] = useState<Record<string, LabDrillResult>>({});
  const [runningId, setRunningId] = useState<string | null>(null);
  const [runningAll, setRunningAll] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const loadStatus = useCallback(async () => {
    setLoadError(null);
    try {
      const res = await demoFetch("/api/rev", "/dept/attack-lab/status", { method: "GET" }, "auditor");
      if (res.status === 403 || res.status === 404) {
        setEnabled(false);
        setDrills([]);
        return;
      }
      if (!res.ok) {
        setEnabled(null);
        setLoadError(`Could not reach sandbox status (HTTP ${res.status}).`);
        return;
      }
      const data = (await res.json()) as {
        enabled?: boolean;
        drills?: LabDrillSummary[];
      };
      setEnabled(Boolean(data.enabled));
      setDrills(Array.isArray(data.drills) ? data.drills : []);
    } catch {
      setEnabled(null);
      setLoadError("Sandbox lab endpoint unavailable — start the local demo stack with BTL_ENABLE_ATTACK_LAB=1.");
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const runDrill = async (drillId: string) => {
    setRunningId(drillId);
    setLoadError(null);
    try {
      const res = await demoFetch(
        "/api/rev",
        `/dept/attack-lab/drills/${encodeURIComponent(drillId)}`,
        { method: "POST" },
        "auditor"
      );
      if (res.status === 403) {
        setEnabled(false);
        setLoadError("Attack Lab is disabled in this environment (BTL_ENABLE_ATTACK_LAB!=1).");
        return;
      }
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { message?: string; error_code?: string };
        setLoadError(body.message ?? body.error_code ?? `Drill failed (HTTP ${res.status}).`);
        return;
      }
      const result = (await res.json()) as LabDrillResult;
      setResults((prev) => ({ ...prev, [drillId]: result }));
    } catch {
      setLoadError("Could not execute sandbox drill — backend unreachable.");
    } finally {
      setRunningId(null);
    }
  };

  const runAllDrills = async () => {
    if (drills.length === 0) return;
    setRunningAll(true);
    for (const d of drills) {
      await runDrill(d.drill_id);
    }
    setRunningAll(false);
  };

  const passedCount = Object.values(results).filter((r) => r.passed).length;

  return (
    <section
      data-testid="insider-attack-lab"
      aria-label={t.ariaAttackLab}
      className="btl-card border-t-4 border-t-[#B91C1C] p-6"
    >
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#D6E0EB] pb-4">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-lg font-bold text-[#0F2942]">Insider Attack Lab</h2>
            <span className="inline-flex rounded-full border border-[#B45309]/40 bg-[#FEF3C7] px-2.5 py-0.5 text-[11px] font-bold tracking-wide text-[#92400E]">
              SANDBOXED SYNTHETIC DRILL — GATED BY BTL_ENABLE_ATTACK_LAB=1, DISABLED IN PRODUCTION
            </span>
          </div>
          <p className="max-w-3xl text-xs leading-relaxed text-[#4A6178]">
            Runs isolated attack drills against temporary SQLite WAL databases, real Ed25519 keys,
            real C2SP witnesses, and real record/log monitors—never modifying seeded records and
            never exposing nonces or private keys.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {Object.keys(results).length > 0 && (
            <span className="rounded-full bg-[#E6F4F0] px-3 py-1 text-xs font-bold text-[#0B5D48] tabular-nums">
              {passedCount} / {drills.length || FALLBACK_DRILL_COUNT} passed
            </span>
          )}
          <button
            type="button"
            disabled={!enabled || runningAll || drills.length === 0}
            onClick={() => void runAllDrills()}
            className="focus-ring btl-btn-primary inline-flex h-9 items-center rounded-lg bg-[#0F2942] px-3.5 text-xs font-semibold text-white hover:bg-[#163656] disabled:opacity-50"
          >
            {runningAll ? "Running drills…" : `Run All ${drills.length || FALLBACK_DRILL_COUNT} Drills`}
          </button>
        </div>
      </div>

      {enabled === false && (
        <div className="mt-4 rounded-xl border border-[#B45309]/35 bg-[#FEF3C7] px-4 py-3 text-xs text-[#92400E]">
          Attack Lab disabled in this environment — set{" "}
          <code className="font-mono font-semibold">BTL_ENABLE_ATTACK_LAB=1</code> on the local demo
          stack to enable sandboxed drills.
        </div>
      )}

      {loadError && (
        <p role="status" className="mt-4 rounded-lg bg-[#FEF3C7] px-3.5 py-2 text-xs text-[#92400E]">
          {loadError}
        </p>
      )}

      {enabled && drills.length > 0 && (
        <div className="mt-5 space-y-3">
          {drills.map((d, idx) => {
            const res = results[d.drill_id];
            const isBusy = runningId === d.drill_id;
            return (
              <div
                key={d.drill_id}
                className="overflow-hidden rounded-xl border border-[#D6E0EB] bg-[#F7F9FC]"
              >
                <div className="flex flex-wrap items-center justify-between gap-3 bg-white px-4 py-3">
                  <div className="flex min-w-0 flex-wrap items-center gap-2.5">
                    <span className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-[#EEF3F9] text-xs font-bold text-[#0F2942] tabular-nums">
                      {idx + 1}
                    </span>
                    <span className="text-sm font-bold text-[#0F2942]">{d.title}</span>
                    <span className="rounded-full border border-[#D6E0EB] bg-[#F7F9FC] px-2.5 py-0.5 text-[11px] font-medium text-[#334E68]">
                      {d.expected_proof}
                    </span>
                    {res && (
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${
                          res.passed
                            ? "bg-[#E6F4F0] text-[#0B5D48]"
                            : "bg-[#FEE2E2] text-[#991B1B]"
                        }`}
                      >
                        {res.passed ? "✓ Blocked / Detected" : "✗ Check Failed"}
                      </span>
                    )}
                  </div>
                  <button
                    type="button"
                    disabled={isBusy || runningAll}
                    onClick={() => void runDrill(d.drill_id)}
                    className="focus-ring btl-btn-tactile inline-flex h-8 shrink-0 items-center rounded-lg border border-[#0F2942] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#0F2942] hover:text-white disabled:opacity-50"
                  >
                    {isBusy ? "Running…" : res ? "Re-run Drill" : "Run Drill"}
                  </button>
                </div>

                {res && (
                  <div
                    data-testid={`attack-lab-result-${d.drill_id}`}
                    className="btl-reveal grid gap-3 border-t border-[#D6E0EB] p-4 md:grid-cols-4"
                  >
                    <div className="rounded-lg border border-[#D6E0EB] bg-white p-3 text-xs">
                      <div className="text-[11px] font-bold uppercase tracking-wider text-[#B91C1C]">
                        Attack Attempted
                      </div>
                      <p className="mt-1.5 leading-relaxed text-[#334E68]">
                        {res.attack_attempted}
                      </p>
                    </div>
                    <div className="rounded-lg border border-[#D6E0EB] bg-white p-3 text-xs">
                      <div className="text-[11px] font-bold uppercase tracking-wider text-[#B45309]">
                        Legacy Portal Blind Spot
                      </div>
                      <p className="mt-1.5 leading-relaxed text-[#334E68]">
                        {res.legacy_blind_spot}
                      </p>
                    </div>
                    <div className="rounded-lg border border-[#0E7A5F]/30 bg-[#E6F4F0]/45 p-3 text-xs">
                      <div className="text-[11px] font-bold uppercase tracking-wider text-[#0B5D48]">
                        BTL Cryptographic Response
                      </div>
                      <p className="mt-1.5 leading-relaxed text-[#0F2942]">{res.btl_response}</p>
                    </div>
                    <div className="rounded-lg border border-[#0F2942]/20 bg-[#EEF3F9]/70 p-3 text-xs">
                      <div className="text-[11px] font-bold uppercase tracking-wider text-[#0F2942]">
                        Exact HTTP / Alert Proof
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                        <span className="rounded bg-[#0F2942] px-2 py-0.5 font-mono text-[11px] font-bold text-white">
                          HTTP {res.http_status}
                        </span>
                        {res.error_code && (
                          <span className="rounded bg-white px-2 py-0.5 font-mono text-[11px] font-semibold text-[#0F2942]">
                            {res.error_code}
                          </span>
                        )}
                      </div>
                      <pre className="mt-2 max-h-28 overflow-auto rounded bg-white/90 p-2 font-mono text-[10px] leading-snug text-[#0F2942]">
                        {JSON.stringify(res.proof, null, 2)}
                      </pre>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};

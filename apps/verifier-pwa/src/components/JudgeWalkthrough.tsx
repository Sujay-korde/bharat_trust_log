import React, { useState } from "react";
import { useI18n } from "../i18n/I18nContext";

export type WalkthroughTarget =
  | "verify"
  | "officer-revenue"
  | "officer-rti"
  | "officer-land"
  | "lab"
  | "audit-limits";

interface JudgeWalkthroughProps {
  onNavigate: (target: WalkthroughTarget) => void;
}

const STEPS: { id: WalkthroughTarget; title: string; detail: string; time: string }[] = [
  {
    id: "verify",
    title: "1. Offline Valid Check",
    detail: "Click Valid Certificate — 0 network calls, pinned clock disclosure, saved-date wording.",
    time: "0:25",
  },
  {
    id: "verify",
    title: "2. 3 Failure Modes + Doc Re-hash",
    detail: "Test Tampered, Missing Proof, and 1-of-3 Witnesses; attach a local file to recompute BTL:v1.",
    time: "0:35",
  },
  {
    id: "officer-revenue",
    title: "3. Live Revenue Lifecycle",
    detail: "Issue v1 → Correct v2 → Revoke → Reinstate with dual-sign handoff & dispute raise/resolve.",
    time: "0:30",
  },
  {
    id: "officer-land",
    title: "4. Live RTI & Land 409 Rules",
    detail: "Show zero RTI text in TB-2, then trigger real HTTP 409 guards on early certify & duplicate parcel.",
    time: "0:30",
  },
  {
    id: "lab",
    title: "5. Audit Ledger & Side-by-Side Diff",
    detail: "Open any record, edit or delete a sandbox copy, and watch the real monitor flag the mismatch.",
    time: "0:35",
  },
  {
    id: "audit-limits",
    title: "6. Audit Evidence & Honest Limits",
    detail: "Review enriched monitor alerts, e5 100k-leaf benchmarks, DPDP 13 May 2027, and A02/T14–T18 limits.",
    time: "0:25",
  },
];

export const JudgeWalkthrough: React.FC<JudgeWalkthroughProps> = ({ onNavigate }) => {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);

  return (
    <div className="fixed bottom-4 right-4 z-50 flex flex-col items-end">
      {open && (
        <aside
          data-testid="judge-walkthrough-drawer"
          aria-label={t.ariaJudgeWalkthrough}
          className="btl-menu-drop mb-2.5 w-[min(22rem,calc(100vw-2rem))] overflow-hidden rounded-2xl border-2 border-[#0F2942] bg-white shadow-xl"
        >
          <div className="flex items-center justify-between bg-[#0F2942] px-4 py-3 text-white">
            <div>
              <h2 className="text-sm font-bold">3-Min Judge Walkthrough</h2>
              <p className="text-[11px] text-slate-200">Click any step to jump straight there</p>
            </div>
            <button
              type="button"
              onClick={() => setOpen(false)}
              aria-label={t.ariaCloseWalkthrough}
              className="focus-ring rounded-lg border border-white/30 px-2 py-1 text-xs font-semibold text-white hover:bg-white/15"
            >
              ✕
            </button>
          </div>
          <ol className="divide-y divide-[#E2E8F0] p-2">
            {STEPS.map((step) => (
              <li key={step.title}>
                <button
                  type="button"
                  onClick={() => {
                    onNavigate(step.id);
                    setOpen(false);
                  }}
                  className="focus-ring flex w-full items-start justify-between gap-2.5 rounded-xl px-2.5 py-2 text-left transition-colors hover:bg-[#EEF3F9]"
                >
                  <div>
                    <div className="text-xs font-bold text-[#0F2942]">{step.title}</div>
                    <p className="mt-0.5 text-[11px] leading-snug text-[#4A6178]">{step.detail}</p>
                  </div>
                  <span className="shrink-0 rounded bg-[#E6EDF5] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#0F2942]">
                    {step.time}
                  </span>
                </button>
              </li>
            ))}
          </ol>
        </aside>
      )}

      <button
        type="button"
        aria-expanded={open}
        aria-label={t.ariaJudgeWalkthrough}
        onClick={() => setOpen((prev) => !prev)}
        className="focus-ring btl-btn-primary inline-flex h-10 items-center gap-2 rounded-full border border-white/25 bg-[#0F2942] px-4 text-xs font-bold text-white shadow-lg hover:bg-[#163656]"
      >
        <span aria-hidden="true" className="h-2 w-2 rounded-full bg-emerald-300" />
        <span>3-Min Judge Walkthrough</span>
      </button>
    </div>
  );
};

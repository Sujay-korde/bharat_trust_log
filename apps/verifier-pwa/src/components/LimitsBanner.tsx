import React from "react";

interface LimitsBannerProps {
  compact?: boolean;
}

const LIMITS = [
  {
    code: "A02",
    title: "Simulated Single-Host Independence",
    body: "In this prototype, issuing departments (TB-1), the BTL Core log (TB-2), and the 3 witnesses + 2 monitors (TB-3) run as separate processes with separate SQLite databases on one host. Production deployment requires independently operated organizations.",
  },
  {
    code: "T14",
    title: "Collusion Residual Limit",
    body: "If the log operator and a quorum of witnesses collude simultaneously, they could present inconsistent histories without being caught until another independent monitor or citizen compares checkpoints.",
  },
  {
    code: "T15",
    title: "Coerced or Colluding Dual-Key Officers",
    body: "Two-person signing (preparer + approver) raises the bar against a single rogue account, but cannot stop two authorized officers who collude or are coerced.",
  },
  {
    code: "T17",
    title: "Origin Truth Boundary",
    body: "A cryptographic match confirms a record matches a signed entry committed at a point in time. It cannot establish whether the underlying real-world facts entered at origin were accurate.",
  },
  {
    code: "T18",
    title: "Pre-Adoption History Boundary",
    body: "Events occurring before an organization's coverage_start_date are outside log coverage. Older records entered later are explicitly labeled BACKFILL or LATE_SUBMISSION.",
  },
] as const;

export const LimitsBanner: React.FC<LimitsBannerProps> = ({ compact = false }) => {
  if (compact) {
    return (
      <section
        aria-label="Honest limits and non-guarantees"
        className="rounded-xl border border-[#E2E8F0] bg-white p-4 text-sm text-[#334E68]"
      >
        <h3 className="mb-2 flex items-center gap-2 font-semibold text-[#0F2942]">
          <svg
            aria-hidden="true"
            className="h-4 w-4 shrink-0 text-[#B45309]"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
          >
            <circle cx="12" cy="12" r="10" />
            <path d="M12 8v4m0 4h.01" strokeLinecap="round" />
          </svg>
          What This Check Cannot Guarantee (Demo Step 10 Limits)
        </h3>
        <ul className="grid gap-1.5 sm:grid-cols-2 lg:grid-cols-5">
          {LIMITS.map((item) => (
            <li
              key={item.code}
              className="rounded-lg border border-[#E2E8F0] bg-[#F7F9FC] px-2.5 py-2 text-xs leading-relaxed"
            >
              <span className="font-mono font-semibold text-[#0F2942]">{item.code}</span>{" "}
              <span className="font-medium text-[#0F2942]">{item.title}:</span>{" "}
              <span>{item.body.split(".")[0]}.</span>
            </li>
          ))}
        </ul>
      </section>
    );
  }

  return (
    <section
      aria-label="Honest limits and non-guarantees"
      className="space-y-4 rounded-xl border border-[#E2E8F0] bg-white p-6 shadow-xs"
    >
      <div className="border-b border-[#E2E8F0] pb-4">
        <h2 className="text-lg font-semibold text-[#0F2942]">
          Honest Limits &amp; Non-Guarantees
        </h2>
        <p className="mt-1 text-sm text-[#334E68]">
          Bharat Trust Log (BTL) verifies cryptographic inclusion, signer authorization, and
          witnessed checkpoint continuity for synthetic demo records. It makes{" "}
          <strong>no claims of legal status, factual accuracy, or absolute immunity to tampering</strong>.
        </p>
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        {LIMITS.map((item) => (
          <article
            key={item.code}
            className="rounded-lg border border-[#E2E8F0] bg-[#F7F9FC] p-4"
          >
            <div className="mb-1 flex items-center gap-2">
              <span className="inline-flex rounded bg-[#0F2942] px-2 py-0.5 font-mono text-xs font-semibold text-white">
                {item.code}
              </span>
              <h3 className="text-sm font-semibold text-[#0F2942]">{item.title}</h3>
            </div>
            <p className="text-sm leading-relaxed text-[#334E68]">{item.body}</p>
          </article>
        ))}
      </div>

      <div className="rounded-lg border border-[#B45309]/30 bg-[#FEF3C7] p-3 text-xs leading-relaxed text-[#92400E]">
        <strong>Prototype Scope Notice:</strong> Synthetic demo data only. Zero real citizen PII,
        zero live government API connections, and zero blockchain or token dependencies.
      </div>
    </section>
  );
};

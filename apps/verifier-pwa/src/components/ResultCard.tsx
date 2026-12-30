import React, { useState } from "react";
import { formatShortHash } from "../crypto/commitment";
import type { VerificationResult } from "../crypto/types";

interface ResultCardProps {
  result: VerificationResult;
  keySourceLabel: string;
  isTestKeyset?: boolean;
}

function submissionClassStyle(cls: string): string {
  if (cls === "LATE_SUBMISSION" || cls === "BACKFILL") {
    return "border-[#B45309]/40 bg-[#FEF3C7] text-[#92400E]";
  }
  return "border-[#0E7A5F]/30 bg-[#E6F4F0] text-[#0E7A5F]";
}

export const ResultCard: React.FC<ResultCardProps> = ({
  result,
  keySourceLabel,
  isTestKeyset = false,
}) => {
  const [detailsOpen, setDetailsOpen] = useState(false);

  if (!result.verified || !result.summary) {
    return (
      <section
        data-testid="verification-result-card"
        data-verdict="NOT_VERIFIED"
        role="alert"
        className="rounded-xl border-2 border-[#B91C1C] bg-white shadow-sm"
      >
        <div className="flex flex-col gap-2 rounded-t-[10px] border-b border-[#B91C1C]/20 bg-[#FEE2E2] px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <svg
              aria-hidden="true"
              className="mt-0.5 h-6 w-6 shrink-0 text-[#B91C1C]"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.2"
            >
              <circle cx="12" cy="12" r="10" />
              <path d="M15 9l-6 6M9 9l6 6" strokeLinecap="round" />
            </svg>
            <div>
              <h2 className="text-lg font-bold text-[#991B1B]">{result.headline}</h2>
              <p className="mt-0.5 text-sm text-[#7F1D1D]">
                {result.reasonMessage ??
                  "The presented proof bundle did not satisfy offline cryptographic verification."}
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {isTestKeyset && (
              <span className="inline-flex w-fit shrink-0 rounded-full border border-[#B45309]/50 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-bold text-[#92400E]">
                Test Vector Keyset — Not Live Trust Anchor
              </span>
            )}
            {result.reasonCode && (
              <span className="inline-flex w-fit shrink-0 rounded bg-[#B91C1C] px-2.5 py-1 font-mono text-xs font-semibold text-white">
                {result.reasonCode}
              </span>
            )}
          </div>
        </div>

        <div className="space-y-4 p-5">
          <p className="text-sm text-[#334E68]">
            Fail-closed rule (C1): Without a complete, valid, witnessed proof bundle signed by
            pinned keys, this verifier will <strong>never</strong> report a match.
          </p>

          <div>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[#334E68]">
              Verification Checklist
            </h3>
            <ul className="space-y-1.5">
              {result.checks.map((c) => (
                <li
                  key={c.id}
                  className={`flex flex-col gap-0.5 rounded-lg border px-3 py-2 text-sm sm:flex-row sm:items-center sm:justify-between ${
                    c.status === "fail"
                      ? "border-[#B91C1C]/30 bg-[#FEE2E2]/50 text-[#991B1B]"
                      : "border-[#E2E8F0] bg-[#F7F9FC] text-[#334E68]"
                  }`}
                >
                  <span className="font-medium">{c.label}</span>
                  <span className="text-xs">{c.detail}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </section>
    );
  }

  const s = result.summary;
  const isStale = s.isStale;
  const accentBorder = isStale ? "border-[#B45309]" : "border-[#0E7A5F]";
  const headerBg = isStale ? "bg-[#FEF3C7] border-[#B45309]/25" : "bg-[#E6F4F0] border-[#0E7A5F]/20";
  const headerText = isStale ? "text-[#92400E]" : "text-[#0B5D48]";
  const iconColor = isStale ? "text-[#B45309]" : "text-[#0E7A5F]";

  return (
    <section
      data-testid="verification-result-card"
      data-verdict={result.verdict}
      aria-live="polite"
      className={`rounded-xl border-2 ${accentBorder} bg-white shadow-sm`}
    >
      {/* Status Header */}
      <div className={`rounded-t-[10px] border-b px-5 py-4 ${headerBg}`}>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            {isStale ? (
              <svg
                aria-hidden="true"
                className={`mt-0.5 h-6 w-6 shrink-0 ${iconColor}`}
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.2"
              >
                <path
                  d="M12 3L2 20h20L12 3z"
                  strokeLinejoin="round"
                />
                <path d="M12 9v4m0 4h.01" strokeLinecap="round" />
              </svg>
            ) : (
              <svg
                aria-hidden="true"
                className={`mt-0.5 h-6 w-6 shrink-0 ${iconColor}`}
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.2"
              >
                <circle cx="12" cy="12" r="10" />
                <path d="M8 12.5l3 3 5-6" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            )}
            <div>
              <h2 className={`text-lg font-bold ${headerText}`}>{result.headline}</h2>
              <p className="mt-0.5 text-xs text-[#334E68]">
                Keyset: <strong>{keySourceLabel}</strong> · Checked locally in browser (0 network
                calls)
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {isTestKeyset && (
              <span
                data-testid="result-test-keyset-badge"
                className="inline-flex rounded-full border border-[#B45309]/50 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-bold text-[#92400E]"
              >
                Test Vector Keyset — Not Live Trust Anchor
              </span>
            )}
            <span
              className={`inline-flex rounded-full border px-2.5 py-0.5 text-xs font-semibold ${submissionClassStyle(s.submissionClass)}`}
            >
              {s.submissionClass}
            </span>
            {isStale && (
              <span
                data-testid="stale-checkpoint-badge"
                className="inline-flex rounded-full border border-[#B45309]/40 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]"
              >
                Stale Checkpoint (&gt;24h)
              </span>
            )}
            {s.suspect && (
              <span
                data-testid="suspect-badge"
                className="inline-flex rounded-full border border-[#B45309]/40 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]"
              >
                Suspect Key Window
              </span>
            )}
            {s.disputeState && s.disputeState !== "No Dispute" && (
              <span
                data-testid="dispute-badge"
                className="inline-flex rounded-full border border-[#B45309]/40 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]"
              >
                Dispute: {s.disputeState}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Exact Mandatory Offline Wording (D6 v2) */}
      <div className="space-y-5 p-5">
        <div
          data-testid="mandatory-offline-wording"
          className="rounded-lg border border-[#334E68]/20 bg-[#F7F9FC] p-3.5 text-sm leading-relaxed text-[#0F2942]"
        >
          <p className="font-medium">{result.mandatoryOfflineWording}</p>
        </div>

        {/* Plain-Language Record Summary Grid */}
        <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <div className="rounded-lg border border-[#E2E8F0] p-3">
            <dt className="text-xs font-medium text-[#334E68]">Issuer Attribution</dt>
            <dd className="mt-1 text-sm font-semibold text-[#0F2942]">{s.issuerId}</dd>
          </div>
          <div className="rounded-lg border border-[#E2E8F0] p-3">
            <dt className="text-xs font-medium text-[#334E68]">Record Type &amp; Event</dt>
            <dd className="mt-1 text-sm font-semibold text-[#0F2942]">
              {s.recordType ?? s.eventType}
              {s.recordVersion !== null ? ` (v${s.recordVersion})` : ""}
            </dd>
          </div>
          <div className="rounded-lg border border-[#E2E8F0] p-3">
            <dt className="text-xs font-medium text-[#334E68]">Checkpoint Age &amp; Date</dt>
            <dd className="mt-1 text-sm font-semibold text-[#0F2942]">
              {s.checkpointAgeHours}h old ·{" "}
              <span className="font-mono text-xs font-normal">{s.checkpointDateUtc}</span>
            </dd>
          </div>
          <div className="rounded-lg border border-[#E2E8F0] p-3">
            <dt className="text-xs font-medium text-[#334E68]">Decision Time (UTC)</dt>
            <dd className="mt-1 font-mono text-xs text-[#0F2942]">{s.decisionTime ?? "—"}</dd>
          </div>
          <div className="rounded-lg border border-[#E2E8F0] p-3">
            <dt className="text-xs font-medium text-[#334E68]">Submission Time (UTC)</dt>
            <dd className="mt-1 font-mono text-xs text-[#0F2942]">{s.submissionTime ?? "—"}</dd>
          </div>
          <div className="rounded-lg border border-[#E2E8F0] p-3">
            <dt className="text-xs font-medium text-[#334E68]">Accepted Time (UTC)</dt>
            <dd className="mt-1 font-mono text-xs text-[#0F2942]">{s.acceptedAt ?? "—"}</dd>
          </div>
          <div className="rounded-lg border border-[#E2E8F0] p-3">
            <dt className="text-xs font-medium text-[#334E68]">Coverage Start Date (ADR-05)</dt>
            <dd className="mt-1 font-mono text-xs font-semibold text-[#0F2942]">
              {s.coverageStartDate}
            </dd>
          </div>
          <div className="rounded-lg border border-[#E2E8F0] p-3">
            <dt className="text-xs font-medium text-[#334E68]">Witness Quorum (C2SP v1.1.0)</dt>
            <dd className="mt-1 text-sm font-semibold text-[#0E7A5F]">
              {s.verifiedWitnessNames.length} distinct verified ({s.verifiedWitnessNames.join(", ")})
            </dd>
          </div>
          <div className="rounded-lg border border-[#E2E8F0] p-3">
            <dt className="text-xs font-medium text-[#334E68]">Signer Roles</dt>
            <dd className="mt-1 text-sm font-semibold text-[#0F2942]">
              {s.signerRoles.join(" + ")}
            </dd>
          </div>
        </dl>

        {/* Check Summary Pills */}
        <div>
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[#334E68]">
            Cryptographic Checks Performed Offline
          </h3>
          <ul className="grid gap-1.5 sm:grid-cols-2">
            {result.checks.map((c) => (
              <li
                key={c.id}
                className={`flex items-start gap-2 rounded-lg border px-3 py-2 text-xs ${
                  c.status === "warn"
                    ? "border-[#B45309]/30 bg-[#FEF3C7]/60 text-[#92400E]"
                    : "border-[#0E7A5F]/20 bg-[#E6F4F0]/50 text-[#0B5D48]"
                }`}
              >
                <span className="mt-0.5 font-bold">
                  {c.status === "warn" ? "!" : "✓"}
                </span>
                <span>
                  <strong className="text-[#0F2942]">{c.label}:</strong> {c.detail}
                </span>
              </li>
            ))}
          </ul>
        </div>

        {/* Expandable Technical Proof Details Drawer */}
        <div className="rounded-lg border border-[#E2E8F0]">
          <button
            type="button"
            aria-expanded={detailsOpen}
            onClick={() => setDetailsOpen((prev) => !prev)}
            className="focus-ring flex w-full items-center justify-between px-4 py-2.5 text-left text-sm font-medium text-[#334E68] hover:bg-[#F7F9FC]"
          >
            <span>Technical Proof Details (hashes, leaf index, cosignatures)</span>
            <span className="font-mono text-xs">{detailsOpen ? "Hide ▲" : "Show ▼"}</span>
          </button>
          {detailsOpen && (
            <div className="space-y-2 border-t border-[#E2E8F0] bg-[#F7F9FC] p-4 font-mono text-xs text-[#0F2942]">
              <div className="grid gap-2 sm:grid-cols-2">
                <div>
                  <span className="text-[#334E68]">Event ID:</span> {s.eventId}
                </div>
                <div>
                  <span className="text-[#334E68]">Event Type:</span> {s.eventType}
                </div>
                <div className="break-all">
                  <span className="text-[#334E68]">Record Ref:</span> {s.recordRef}
                </div>
                <div>
                  <span className="text-[#334E68]">Leaf Index / Tree Size:</span> {s.leafIndex} /{" "}
                  {s.treeSize} ({s.inclusionPathLength} sibling hashes)
                </div>
                <div className="break-all sm:col-span-2">
                  <span className="text-[#334E68]">Log Origin:</span> {s.origin}
                </div>
                <div className="break-all sm:col-span-2">
                  <span className="text-[#334E68]">Root Hash (b64):</span> {s.rootHashB64}
                </div>
                <div className="break-all sm:col-span-2">
                  <span className="text-[#334E68]">BTL:v1 Commitment:</span>{" "}
                  {s.commitment ?? "—"}
                </div>
                {s.holderPubkeySha256 && (
                  <div className="break-all sm:col-span-2">
                    <span className="text-[#334E68]">Holder Key Hash:</span>{" "}
                    {s.holderPubkeySha256}
                  </div>
                )}
                {s.uniquenessTag && (
                  <div className="break-all sm:col-span-2">
                    <span className="text-[#334E68]">HMAC Uniqueness Tag:</span>{" "}
                    {formatShortHash(s.uniquenessTag, 16)}
                  </div>
                )}
                <div className="break-all sm:col-span-2">
                  <span className="text-[#334E68]">Signer Key IDs:</span>{" "}
                  {s.signerKeyIds.join(", ")}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};

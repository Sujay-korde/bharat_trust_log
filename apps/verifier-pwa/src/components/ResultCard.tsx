import React, { useState } from "react";
import { formatShortHash } from "../crypto/commitment";
import type { VerificationResult } from "../crypto/types";
import { useI18n } from "../i18n/I18nContext";

interface ResultCardProps {
  result: VerificationResult;
  keySourceLabel: string;
  isTestKeyset?: boolean;
  headingRef?: React.RefObject<HTMLHeadingElement | null>;
}

const CheckStatusIcon: React.FC<{ status: "pass" | "fail" | "warn" | "skip" }> = ({ status }) => {
  if (status === "pass") {
    return (
      <span
        data-testid="check-icon-pass"
        aria-label="Passed"
        className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#E6F4F0] text-[#0E7A5F]"
      >
        <svg aria-hidden="true" className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.6">
          <path d="M4.5 10.5l3.5 3.5 7.5-8" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </span>
    );
  }
  if (status === "warn") {
    return (
      <span
        data-testid="check-icon-warn"
        aria-label="Warning"
        className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#FEF3C7] text-[#B45309]"
      >
        <svg aria-hidden="true" className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.3">
          <path d="M10 3l7.5 13h-15L10 3z" strokeLinejoin="round" />
          <path d="M10 8v3.5m0 2.5h.01" strokeLinecap="round" />
        </svg>
      </span>
    );
  }
  if (status === "fail") {
    return (
      <span
        data-testid="check-icon-fail"
        aria-label="Failed"
        className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#FEE2E2] text-[#B91C1C]"
      >
        <svg aria-hidden="true" className="h-3.5 w-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.6">
          <path d="M6 6l8 8M14 6l-8 8" strokeLinecap="round" />
        </svg>
      </span>
    );
  }
  return (
    <span
      data-testid="check-icon-skip"
      aria-label="Skipped"
      className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[#E2E8F0] text-[#4A6178]"
    >
      <svg aria-hidden="true" className="h-3 w-3" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.4">
        <path d="M5 10h10" strokeLinecap="round" />
      </svg>
    </span>
  );
};

function submissionClassStyle(cls: string): string {
  if (cls === "LATE_SUBMISSION" || cls === "BACKFILL") {
    return "bg-[#FEF3C7] text-[#92400E]";
  }
  return "bg-[#E6F4F0] text-[#0B5D48]";
}

function humanRecordType(raw: string | null): string {
  if (!raw) return "Public Record";
  return raw
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function formatDateOnly(iso: string | null): string {
  if (!iso) return "—";
  return iso.slice(0, 10);
}

export const ResultCard: React.FC<ResultCardProps> = ({
  result,
  keySourceLabel,
  isTestKeyset = false,
  headingRef,
}) => {
  const { t } = useI18n();
  const [detailsOpen, setDetailsOpen] = useState(false);

  const timingLabel = (cls: string) => {
    if (cls === "LATE_SUBMISSION") return t.timingLate;
    if (cls === "BACKFILL") return t.timingBackfill;
    return t.timingOnTime;
  };

  const reasonHeadline = (code: string | null) => {
    if (!code) return t.reasonGeneric;
    switch (code) {
      case "VC_PROOF_INVALID":
      case "SIGNATURE_INVALID":
      case "EVENT_SIGNATURE_INVALID":
      case "INVALID_SIGNATURES":
      case "COMMITMENT_MISMATCH":
        return t.reasonAltered;
      case "WITNESS_QUORUM_NOT_MET":
        return t.reasonQuorum;
      case "MISSING_INCLUSION_PROOF":
      case "INCLUSION_PROOF_INVALID":
      case "MALFORMED_MERKLE_PROOF":
      case "INCOMPLETE_BUNDLE":
        return t.reasonMissing;
      case "VC_SIGNER_NOT_PINNED":
      case "UNKNOWN_SIGNER_KEY":
      case "UNKNOWN_ISSUER_KEY":
      case "ISSUER_NOT_PINNED":
      case "ISSUER_KEY_REVOKED":
      case "KEY_REVOKED":
        return t.reasonUntrustedKey;
      default:
        return t.reasonGeneric;
    }
  };

  if (!result.verified || !result.summary) {
    return (
      <section
        data-testid="verification-result-card"
        data-verdict="NOT_VERIFIED"
        role="alert"
        className="btl-reveal overflow-hidden rounded-2xl border border-[#B91C1C]/45 bg-white shadow-sm"
      >
        <div className="flex flex-col gap-3 border-b border-[#B91C1C]/20 bg-[#FEE2E2] px-6 py-5 sm:flex-row sm:items-start sm:justify-between">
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
              <h2
                ref={headingRef}
                tabIndex={-1}
                className="text-lg font-bold tracking-tight text-[#991B1B] focus:outline-none"
              >
                {t.verdictInvalid}
              </h2>
              <p className="mt-0.5 text-sm font-medium text-[#7F1D1D]">
                {reasonHeadline(result.reasonCode)}
              </p>
            </div>
          </div>

          {isTestKeyset && (
            <span
              data-testid="result-test-keyset-badge"
              className="inline-flex w-fit shrink-0 rounded-full border border-[#B45309]/40 bg-[#FEF3C7] px-3 py-1 text-xs font-semibold text-[#92400E]"
            >
              {t.testKeysetWarning}
            </span>
          )}
        </div>

        <div className="space-y-4 px-6 py-5">
          <p className="text-sm leading-relaxed text-[#334E68]">{t.invalidExplanation}</p>

          <div>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-[#4A6178]">
              {t.checksCompleted}
            </h3>
            <ul className="divide-y divide-[#E2E8F0] rounded-xl border border-[#E2E8F0]">
              {result.checks.map((c) => {
                const rowClass =
                  c.status === "fail"
                    ? "bg-[#FEE2E2]/45 text-[#991B1B]"
                    : c.status === "warn"
                      ? "bg-[#FEF3C7]/45 text-[#92400E]"
                      : c.status === "pass"
                        ? "bg-[#E6F4F0]/30 text-[#0B5D48]"
                        : "bg-[#F8FAFC] text-[#4A6178]";
                return (
                  <li
                    key={c.id}
                    data-check-status={c.status}
                    className={`flex flex-col gap-1 px-4 py-2.5 text-sm sm:flex-row sm:items-center sm:justify-between ${rowClass}`}
                  >
                    <span className="flex items-center gap-2 font-medium">
                      <CheckStatusIcon status={c.status} />
                      <span>{c.label}</span>
                    </span>
                    <span className="pl-7 text-xs sm:pl-0 sm:text-right">{c.detail}</span>
                  </li>
                );
              })}
            </ul>
          </div>

          <div className="rounded-xl border border-[#E2E8F0]">
            <button
              type="button"
              aria-expanded={detailsOpen}
              onClick={() => setDetailsOpen((prev) => !prev)}
              className="focus-ring flex w-full items-center justify-between px-4 py-2.5 text-left text-xs font-semibold text-[#334E68] transition-colors hover:bg-[#F7F9FC] hover:text-[#0F2942]"
            >
              <span>{t.technicalProofDetails}</span>
              <span className="font-mono text-[11px]">
                {detailsOpen ? t.hideLabel : t.showLabel}
              </span>
            </button>
            {detailsOpen && (
              <div className="space-y-1.5 border-t border-[#E2E8F0] bg-[#F7F9FC] p-4 font-mono text-xs text-[#0F2942]">
                <div>
                  <span className="text-[#4A6178]">Verdict Code:</span> {result.verdict}
                </div>
                <div>
                  <span className="text-[#4A6178]">Reason Code:</span>{" "}
                  {result.reasonCode ?? "UNKNOWN"}
                </div>
                <div>
                  <span className="text-[#4A6178]">Detail:</span> {result.reasonMessage ?? result.headline}
                </div>
                <div>
                  <span className="text-[#4A6178]">Keyset:</span>{" "}
                  {isTestKeyset ? "Golden Vector Test Keyset" : "Default Trust Keys (pinnedKeys.json)"}
                </div>
              </div>
            )}
          </div>
        </div>
      </section>
    );
  }

  const s = result.summary;
  const isStale = s.isStale;
  const accentBorder = isStale ? "border-[#B45309]/45" : "border-[#0E7A5F]/40";
  const headerBg = isStale
    ? "bg-[#FEF3C7] border-[#B45309]/20"
    : "bg-[#E6F4F0] border-[#0E7A5F]/20";
  const headerText = isStale ? "text-[#92400E]" : "text-[#0B5D48]";
  const iconColor = isStale ? "text-[#B45309]" : "text-[#0E7A5F]";

  return (
    <section
      data-testid="verification-result-card"
      data-verdict={result.verdict}
      aria-live="polite"
      className={`btl-reveal overflow-hidden rounded-2xl border ${accentBorder} bg-white shadow-sm`}
    >
      {/* Band 1: Verdict Header */}
      <div className={`border-b px-6 py-5 ${headerBg}`}>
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
                <path d="M12 3L2 20h20L12 3z" strokeLinejoin="round" />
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
              <h2
                ref={headingRef}
                tabIndex={-1}
                className={`text-lg font-bold tracking-tight ${headerText} focus:outline-none`}
              >
                {isStale ? t.verdictStale : t.verdictValid}
              </h2>
              <p className="mt-0.5 text-sm text-[#334E68]">
                {humanRecordType(s.recordType)} · {s.issuerId}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {isTestKeyset && (
              <span
                data-testid="result-test-keyset-badge"
                className="inline-flex rounded-full border border-[#B45309]/40 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]"
              >
                {t.testKeysetWarning}
              </span>
            )}
            <span
              className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-medium ${submissionClassStyle(s.submissionClass)}`}
            >
              {timingLabel(s.submissionClass)}
            </span>
            {isStale && (
              <span
                data-testid="stale-checkpoint-badge"
                className="inline-flex rounded-full border border-[#B45309]/35 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]"
              >
                {t.badgeStale}
              </span>
            )}
            {s.suspect && (
              <span
                data-testid="suspect-badge"
                className="inline-flex rounded-full border border-[#B45309]/35 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]"
              >
                {t.badgeSuspect}
              </span>
            )}
            {s.disputeState && s.disputeState !== "No Dispute" && (
              <span
                data-testid="dispute-badge"
                className="inline-flex rounded-full border border-[#B45309]/35 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]"
              >
                {t.badgeDisputeOpen}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Band 2: Key Facts & Freshness + Mandatory Offline Wording */}
      <div className="space-y-5 px-6 py-5">
        <dl className="grid gap-x-6 gap-y-4 border-b border-[#E2E8F0] pb-5 sm:grid-cols-2 lg:grid-cols-3">
          <div>
            <dt className="text-xs font-medium text-[#4A6178]">{t.factIssuer}</dt>
            <dd className="mt-0.5 text-sm font-semibold text-[#0F2942]">{s.issuerId}</dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-[#4A6178]">{t.factDecisionDate}</dt>
            <dd className="mt-0.5 text-sm font-semibold text-[#0F2942]">
              {formatDateOnly(s.decisionTime)}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-[#4A6178]">{t.factLoggedDate}</dt>
            <dd className="mt-0.5 text-sm font-semibold text-[#0F2942]">
              {formatDateOnly(s.acceptedAt ?? s.submissionTime)}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-[#4A6178]">{t.factCheckpointAge}</dt>
            <dd className="mt-0.5 text-sm font-semibold text-[#0F2942]">
              {s.isSimulatedStale ? (
                <>
                  <span className="text-[#92400E]">
                    Simulated: &gt;{s.staleThresholdHours}h old (threshold: {s.staleThresholdHours}h)
                  </span>
                  <span className="mt-0.5 block text-xs font-normal text-[#4A6178]">
                    Actual age: {s.checkpointAgeHours}
                    {t.ageHoursUnit}
                    {s.isPinnedReferenceClock ? " (pinned fixture clock)" : ""} ·{" "}
                    {s.checkpointDateUtc}
                  </span>
                </>
              ) : (
                <>
                  <span>
                    {s.checkpointAgeHours}
                    {t.ageHoursUnit}
                    {s.isPinnedReferenceClock ? " (pinned fixture clock)" : ""}
                  </span>
                  <span className="mt-0.5 block text-xs font-normal text-[#4A6178]">
                    Saved checkpoint: {s.checkpointDateUtc}
                  </span>
                </>
              )}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-[#4A6178]">{t.factTrackingStart}</dt>
            <dd className="mt-0.5 text-sm font-semibold text-[#0F2942]">
              {s.coverageStartDate}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-[#4A6178]">{t.factWitnessApprovals}</dt>
            <dd className="mt-0.5 text-sm font-semibold text-[#0B5D48]">
              {t.witnessCountFmt(s.verifiedWitnessNames.length)}
            </dd>
          </div>
        </dl>

        {/* Verbatim Mandatory Offline Wording (localized cleanly for hi/mr; exact verbatim EN) */}
        <div
          data-testid="mandatory-offline-wording"
          className="rounded-xl border border-[#CBD5E1]/70 bg-[#F7F9FC] px-4 py-3.5 text-sm leading-relaxed text-[#0F2942]"
        >
          <p>{t.mandatoryOfflineWording(s.checkpointDateUtc)}</p>
        </div>

        {/* Band 3: Collapsed Technical Proof Details Drawer */}
        <div className="rounded-xl border border-[#E2E8F0]">
          <button
            type="button"
            aria-expanded={detailsOpen}
            onClick={() => setDetailsOpen((prev) => !prev)}
            className="focus-ring flex w-full items-center justify-between px-4 py-2.5 text-left text-xs font-semibold text-[#334E68] transition-colors hover:bg-[#F7F9FC] hover:text-[#0F2942]"
          >
            <span>{t.technicalProofDetails}</span>
            <span className="font-mono text-[11px]">
              {detailsOpen ? t.hideLabel : t.showLabel}
            </span>
          </button>
          {detailsOpen && (
            <div className="space-y-3 border-t border-[#E2E8F0] bg-[#F7F9FC] p-4 font-mono text-xs text-[#0F2942]">
              <div className="grid gap-2 sm:grid-cols-2">
                <div>
                  <span className="text-[#4A6178]">Verdict Enum:</span> {result.verdict}
                </div>
                <div>
                  <span className="text-[#4A6178]">Submission Class:</span> {s.submissionClass}
                </div>
                <div>
                  <span className="text-[#4A6178]">Event ID:</span> {s.eventId}
                </div>
                <div>
                  <span className="text-[#4A6178]">Event Type:</span> {s.eventType}
                </div>
                <div className="break-all">
                  <span className="text-[#4A6178]">Record Ref:</span> {s.recordRef}
                </div>
                <div>
                  <span className="text-[#4A6178]">Leaf Index / Tree Size:</span> {s.leafIndex} /{" "}
                  {s.treeSize} ({s.inclusionPathLength} sibling hashes)
                </div>
                <div>
                  <span className="text-[#4A6178]">Checkpoint UTC:</span> {s.checkpointDateUtc}
                </div>
                <div>
                  <span className="text-[#4A6178]">Keyset Source:</span>{" "}
                  {isTestKeyset
                    ? "Golden Vector Test Keyset"
                    : `${keySourceLabel} (pinnedKeys.json)`}
                </div>
                <div className="break-all sm:col-span-2">
                  <span className="text-[#4A6178]">Log Origin:</span> {s.origin}
                </div>
                <div className="break-all sm:col-span-2">
                  <span className="text-[#4A6178]">Root Hash (b64):</span> {s.rootHashB64}
                </div>
                <div className="break-all sm:col-span-2">
                  <span className="text-[#4A6178]">BTL:v1 Commitment:</span>{" "}
                  {s.commitment ?? "—"}
                </div>
                {s.holderPubkeySha256 && (
                  <div className="break-all sm:col-span-2">
                    <span className="text-[#4A6178]">holder_pubkey_sha256:</span>{" "}
                    {s.holderPubkeySha256}
                  </div>
                )}
                {s.uniquenessTag && (
                  <div className="break-all sm:col-span-2">
                    <span className="text-[#4A6178]">HMAC Tag (truncated):</span>{" "}
                    {formatShortHash(s.uniquenessTag, 16)}
                  </div>
                )}
                <div className="break-all sm:col-span-2">
                  <span className="text-[#4A6178]">Signer Key IDs ({s.signerRoles.join(" + ")}):</span>{" "}
                  {s.signerKeyIds.join(", ")}
                </div>
                <div className="break-all sm:col-span-2">
                  <span className="text-[#4A6178]">Witnesses (C2SP v1.1.0):</span>{" "}
                  {s.verifiedWitnessNames.join(", ")}
                </div>
                {s.disputeState && s.disputeState !== "No Dispute" && (
                  <div className="sm:col-span-2">
                    <span className="text-[#4A6178]">Dispute State:</span> {s.disputeState}
                  </div>
                )}
              </div>

              <div className="border-t border-[#E2E8F0] pt-2.5">
                <p className="mb-1.5 font-sans text-[11px] font-semibold uppercase tracking-wider text-[#4A6178]">
                  Raw Offline Check Results
                </p>
                <ul className="space-y-1">
                  {result.checks.map((c) => (
                    <li key={c.id} className="text-[11px] text-[#334E68]">
                      <span
                        className={
                          c.status === "fail"
                            ? "text-[#991B1B]"
                            : c.status === "warn"
                              ? "text-[#92400E]"
                              : c.status === "pass"
                                ? "text-[#0B5D48]"
                                : "text-[#4A6178]"
                        }
                      >
                        [{c.status.toUpperCase()}]
                      </span>{" "}
                      <strong>{c.label}:</strong> {c.detail}
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};

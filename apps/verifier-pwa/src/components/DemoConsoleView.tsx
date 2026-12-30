import React, { useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n/I18nContext";

export type DeptSection = "revenue" | "rti" | "land";

interface DeptHealth {
  rev: string;
  rti: string;
  land: string;
  btl: string;
}

interface InboxMessage {
  msg_id: string;
  record_ref: string;
  event_type: string;
  summary: string;
  event_id: string | null;
  created_at_utc: string;
}

interface DemoConsoleViewProps {
  isOnline: boolean;
  focusSection?: DeptSection | null;
}

export const DemoConsoleView: React.FC<DemoConsoleViewProps> = ({
  isOnline,
  focusSection = null,
}) => {
  const { t } = useI18n();
  const [health, setHealth] = useState<DeptHealth | null>(null);
  const [healthLoading, setHealthLoading] = useState(false);
  const [healthOpen, setHealthOpen] = useState(false);

  const [recordType, setRecordType] = useState("income_certificate");
  const [inboxHandle, setInboxHandle] = useState("citizen-demo-01");
  const [band, setBand] = useState("SYNTH_BAND_A");
  const [subClass, setSubClass] = useState("NORMAL");
  const [issueOut, setIssueOut] = useState<string | null>(null);
  const [issueErr, setIssueErr] = useState<string | null>(null);
  const [issueJsonOpen, setIssueJsonOpen] = useState(false);

  const [inboxMsgs, setInboxMsgs] = useState<InboxMessage[] | null>(null);
  const [inboxErr, setInboxErr] = useState<string | null>(null);

  const [dispRef, setDispRef] = useState("");
  const [dispEventId, setDispEventId] = useState("");
  const [dispReason, setDispReason] = useState("FACTUAL_ERROR");
  const [dispOut, setDispOut] = useState<string | null>(null);
  const [dispErr, setDispErr] = useState<string | null>(null);

  const [lookupRef, setLookupRef] = useState("");
  const [lookupEventId, setLookupEventId] = useState("");
  const [lookupOut, setLookupOut] = useState<string | null>(null);
  const [lookupErr, setLookupErr] = useState<string | null>(null);
  const [lookupOpen, setLookupOpen] = useState(false);

  const revenueRef = useRef<HTMLElement>(null);
  const rtiRef = useRef<HTMLElement>(null);
  const landRef = useRef<HTMLElement>(null);

  useEffect(() => {
    if (!focusSection) return;
    const target =
      focusSection === "revenue"
        ? revenueRef.current
        : focusSection === "rti"
          ? rtiRef.current
          : landRef.current;
    if (target && typeof target.scrollIntoView === "function") {
      target.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, [focusSection]);

  const checkHealth = async () => {
    setHealthLoading(true);
    setHealthOpen(true);
    const probe = async (path: string) => {
      try {
        const res = await fetch(path);
        return res.ok ? "Ready" : `HTTP ${res.status}`;
      } catch {
        return "Unreachable";
      }
    };
    const [rev, rti, land, btl] = await Promise.all([
      probe("/api/rev/readyz"),
      probe("/api/rti/readyz"),
      probe("/api/land/readyz"),
      probe("/api/btl/readyz"),
    ]);
    setHealth({ rev, rti, land, btl });
    setHealthLoading(false);
  };

  const handleIssue = async (e: React.FormEvent) => {
    e.preventDefault();
    setIssueOut(null);
    setIssueErr(null);
    try {
      const res = await fetch("/api/rev/dept/records/issue", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          record_type: recordType,
          mock_inbox_handle: inboxHandle,
          synthetic_claims: { band, cohort: 42 },
          submission_class: subClass,
        }),
      });
      const json = (await res.json()) as Record<string, unknown>;
      if (!res.ok) {
        throw new Error(JSON.stringify(json));
      }
      setIssueOut(JSON.stringify(json, null, 2));
      setIssueJsonOpen(true);
      if (typeof json.record_ref === "string") {
        setDispRef(json.record_ref);
        setLookupRef(json.record_ref);
      }
      if (typeof json.event_id === "string") {
        setDispEventId(json.event_id);
        setLookupEventId(json.event_id);
      }
    } catch (err) {
      setIssueErr(
        err instanceof Error ? err.message : "Could not reach the Revenue Dept service."
      );
    }
  };

  const handleLoadInbox = async () => {
    setInboxErr(null);
    try {
      const res = await fetch(`/api/rev/dept/inbox/${encodeURIComponent(inboxHandle)}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as { messages: InboxMessage[] };
      setInboxMsgs(json.messages ?? []);
    } catch (err) {
      setInboxErr(err instanceof Error ? err.message : "Could not load the Alert Inbox.");
    }
  };

  const handleDispute = async (e: React.FormEvent) => {
    e.preventDefault();
    setDispOut(null);
    setDispErr(null);
    try {
      const res = await fetch("/api/rev/dept/disputes/submit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          record_ref: dispRef.trim(),
          target_event_id: dispEventId.trim(),
          reason_code: dispReason.trim(),
        }),
      });
      const json = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(JSON.stringify(json));
      setDispOut(JSON.stringify(json, null, 2));
    } catch (err) {
      setDispErr(err instanceof Error ? err.message : "Dispute submission failed.");
    }
  };

  const handleLookupHistory = async () => {
    setLookupErr(null);
    setLookupOut(null);
    try {
      const res = await fetch(
        `/api/btl/v1/records/${encodeURIComponent(lookupRef.trim())}/history`
      );
      const json = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${JSON.stringify(json)}`);
      setLookupOut(JSON.stringify(json, null, 2));
      setLookupOpen(true);
    } catch (err) {
      setLookupErr(err instanceof Error ? err.message : "History lookup failed.");
    }
  };

  const handleFetchProof = async () => {
    setLookupErr(null);
    setLookupOut(null);
    try {
      const res = await fetch(`/api/btl/v1/proofs/${encodeURIComponent(lookupEventId.trim())}`);
      const json = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${JSON.stringify(json)}`);
      setLookupOut(JSON.stringify(json, null, 2));
      setLookupOpen(true);
    } catch (err) {
      setLookupErr(err instanceof Error ? err.message : "Log proof lookup failed.");
    }
  };

  const handleFetchBundle = async () => {
    setLookupErr(null);
    setLookupOut(null);
    try {
      const res = await fetch(`/api/rev/dept/bundles/${encodeURIComponent(lookupEventId.trim())}`);
      const json = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${JSON.stringify(json)}`);
      setLookupOut(JSON.stringify(json, null, 2));
      setLookupOpen(true);
    } catch (err) {
      setLookupErr(err instanceof Error ? err.message : "Proof file download failed.");
    }
  };

  const badgeTone = (status: string) =>
    status === "Ready"
      ? "bg-[#E6F4F0] text-[#0B5D48]"
      : "bg-[#FEF3C7] text-[#92400E]";

  const readyCount = health
    ? [health.btl, health.rev, health.rti, health.land].filter((v) => v === "Ready").length
    : null;

  return (
    <div className="mx-auto max-w-6xl space-y-8 px-4 py-10 md:py-14">
      <section className="space-y-4">
        <div>
          <h1 className="text-[26px] font-bold tracking-[-0.025em] text-[#0F2942] md:text-[34px]">
            {t.manageTitle}
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-[#4A6178] md:text-base">
            {t.manageSubtitle}
          </p>
        </div>

        {/* Compact Collapsible Service Health Bar */}
        <div className="btl-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3">
            <button
              type="button"
              aria-expanded={healthOpen}
              onClick={() => setHealthOpen((prev) => !prev)}
              className="focus-ring flex items-center gap-2.5 text-left text-sm font-semibold text-[#0F2942]"
            >
              <span>{t.serviceHealth}</span>
              {readyCount !== null ? (
                <span
                  className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                    readyCount === 4
                      ? "bg-[#E6F4F0] text-[#0B5D48]"
                      : "bg-[#FEF3C7] text-[#92400E]"
                  }`}
                >
                  {t.serviceHealthReadyCount(readyCount)}
                </span>
              ) : (
                <span className="text-xs font-normal text-[#4A6178]">
                  {t.serviceHealthNotChecked}
                </span>
              )}
              <span className="font-mono text-[11px] text-[#4A6178]">
                {healthOpen ? "▲" : "▼"}
              </span>
            </button>

            <button
              type="button"
              onClick={() => void checkHealth()}
              disabled={healthLoading}
              className="focus-ring inline-flex h-8 items-center rounded-lg border border-[#CBD5E1] bg-white px-3 text-xs font-medium text-[#0F2942] transition-colors hover:border-[#0F2942] hover:bg-[#F7F9FC] disabled:opacity-60"
            >
              {healthLoading ? t.checkingServiceHealth : t.checkServiceHealth}
            </button>
          </div>

          {healthOpen && (
            <div className="border-t border-[#E2E8F0] bg-[#F7F9FC] px-5 py-3.5">
              {!isOnline && (
                <p className="mb-3 rounded-lg bg-[#FEF3C7] px-3 py-2 text-xs text-[#92400E]">
                  {t.serviceOfflineWarn}
                </p>
              )}
              {health ? (
                <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
                  {[
                    { label: t.svcCoreLog, detail: "/api/btl (:8000)", val: health.btl },
                    { label: t.svcRevenue, detail: "/api/rev (:8201)", val: health.rev },
                    { label: t.svcRti, detail: "/api/rti (:8202)", val: health.rti },
                    { label: t.svcLand, detail: "/api/land (:8203)", val: health.land },
                  ].map((s) => (
                    <div
                      key={s.label}
                      title={s.detail}
                      className="flex items-center justify-between rounded-xl border border-[#E2E8F0] bg-white px-3.5 py-2.5 text-xs"
                    >
                      <span className="font-medium text-[#0F2942]">{s.label}</span>
                      <span className={`rounded-full px-2.5 py-0.5 font-semibold ${badgeTone(s.val)}`}>
                        {s.val}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-[#4A6178]">{t.serviceHealthHint}</p>
              )}
            </div>
          )}
        </div>
      </section>

      {/* Revenue Certificate Issuance & Citizen Dispute */}
      <section
        ref={revenueRef}
        className={`btl-card p-6 ${focusSection === "revenue" ? "ring-2 ring-[#0F2942]/20" : ""}`}
      >
        <div className="border-b border-[#E2E8F0] pb-4">
          <h2 className="text-lg font-semibold text-[#0F2942]">{t.issueSectionTitle}</h2>
          <p className="mt-1 text-sm text-[#4A6178]">{t.issueSectionSub}</p>
        </div>

        <div className="mt-5 grid gap-5 lg:grid-cols-2">
          <form
            onSubmit={(e) => void handleIssue(e)}
            className="space-y-4 rounded-xl border border-[#E2E8F0] bg-[#F7F9FC] p-5"
          >
            <h3 className="text-sm font-semibold text-[#0F2942]">{t.newCertHeading}</h3>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="text-xs font-medium text-[#334E68]">
                {t.labelRecordType}
                <select
                  value={recordType}
                  onChange={(e) => setRecordType(e.target.value)}
                  className="focus-ring mt-1 w-full rounded-lg border border-[#CBD5E1] bg-white px-2.5 py-2 text-xs text-[#0F2942]"
                >
                  <option value="income_certificate">{t.optIncome}</option>
                  <option value="domicile_certificate">{t.optDomicile}</option>
                  <option value="caste_certificate">{t.optCaste}</option>
                </select>
              </label>
              <label className="text-xs font-medium text-[#334E68]">
                {t.labelTiming}
                <select
                  value={subClass}
                  onChange={(e) => setSubClass(e.target.value)}
                  className="focus-ring mt-1 w-full rounded-lg border border-[#CBD5E1] bg-white px-2.5 py-2 text-xs text-[#0F2942]"
                >
                  <option value="NORMAL">{t.optNormal}</option>
                  <option value="LATE_SUBMISSION">{t.optLate}</option>
                  <option value="BACKFILL">{t.optBackfill}</option>
                </select>
              </label>
              <label className="text-xs font-medium text-[#334E68]">
                {t.labelInboxHandle}
                <input
                  value={inboxHandle}
                  onChange={(e) => setInboxHandle(e.target.value)}
                  className="focus-ring mt-1 w-full rounded-lg border border-[#CBD5E1] bg-white px-2.5 py-2 font-mono text-xs text-[#0F2942]"
                />
              </label>
              <label className="text-xs font-medium text-[#334E68]">
                {t.labelSynthBand}
                <input
                  value={band}
                  onChange={(e) => setBand(e.target.value)}
                  className="focus-ring mt-1 w-full rounded-lg border border-[#CBD5E1] bg-white px-2.5 py-2 font-mono text-xs text-[#0F2942]"
                />
              </label>
            </div>
            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="submit"
                className="focus-ring inline-flex h-10 items-center rounded-lg bg-[#0F2942] px-4 text-xs font-semibold text-white transition-colors hover:bg-[#163656]"
              >
                {t.btnIssueCert}
              </button>
              <button
                type="button"
                onClick={() => void handleLoadInbox()}
                className="focus-ring inline-flex h-10 items-center rounded-lg border border-[#CBD5E1] bg-white px-4 text-xs font-semibold text-[#0F2942] transition-colors hover:bg-[#F1F5F9]"
              >
                {t.btnOpenInbox}
              </button>
            </div>
            {issueErr && (
              <p role="alert" className="rounded-lg bg-[#FEE2E2] px-3 py-2 text-xs text-[#991B1B]">
                {issueErr}
              </p>
            )}
            {issueOut && (
              <div className="rounded-lg border border-[#E2E8F0] bg-white">
                <button
                  type="button"
                  aria-expanded={issueJsonOpen}
                  onClick={() => setIssueJsonOpen((prev) => !prev)}
                  className="focus-ring flex w-full items-center justify-between px-3 py-2 text-left text-xs font-medium text-[#0B5D48]"
                >
                  <span>{t.issuedSuccessToggle}</span>
                  <span className="font-mono text-[11px]">
                    {issueJsonOpen ? t.hideLabel : t.showLabel}
                  </span>
                </button>
                {issueJsonOpen && (
                  <pre className="max-h-40 overflow-auto border-t border-[#E2E8F0] p-2.5 font-mono text-[11px] text-[#0F2942]">
                    {issueOut}
                  </pre>
                )}
              </div>
            )}
          </form>

          <form
            onSubmit={(e) => void handleDispute(e)}
            className="space-y-4 rounded-xl border border-[#E2E8F0] bg-[#F7F9FC] p-5"
          >
            <h3 className="text-sm font-semibold text-[#0F2942]">{t.disputeHeading}</h3>
            <label className="block text-xs font-medium text-[#334E68]">
              {t.labelRecordRef}
              <input
                value={dispRef}
                onChange={(e) => setDispRef(e.target.value)}
                placeholder="urn:btl:cert:..."
                className="focus-ring mt-1 w-full rounded-lg border border-[#CBD5E1] bg-white px-2.5 py-2 font-mono text-xs text-[#0F2942]"
              />
            </label>
            <label className="block text-xs font-medium text-[#334E68]">
              {t.labelTargetEvent}
              <input
                value={dispEventId}
                onChange={(e) => setDispEventId(e.target.value)}
                placeholder="evt-..."
                className="focus-ring mt-1 w-full rounded-lg border border-[#CBD5E1] bg-white px-2.5 py-2 font-mono text-xs text-[#0F2942]"
              />
            </label>
            <label className="block text-xs font-medium text-[#334E68]">
              {t.labelReasonCode}
              <select
                value={dispReason}
                onChange={(e) => setDispReason(e.target.value)}
                className="focus-ring mt-1 w-full rounded-lg border border-[#CBD5E1] bg-white px-2.5 py-2 text-xs text-[#0F2942]"
              >
                <option value="FACTUAL_ERROR">{t.reasonFactual}</option>
                <option value="UNAUTHORIZED_ISSUE">{t.reasonUnauthorized}</option>
                <option value="ALTERED_CONTENT">{t.disputeReasonAltered}</option>
                <option value="MISSING_RECORD">{t.disputeReasonMissing}</option>
                <option value="DUPLICATE_ISSUE">{t.reasonDuplicate}</option>
                <option value="PROCEDURAL_LAPSE">{t.reasonProcedural}</option>
              </select>
            </label>
            <button
              type="submit"
              disabled={!dispRef.trim() || !dispEventId.trim()}
              className="focus-ring inline-flex h-10 items-center rounded-lg bg-[#B45309] px-4 text-xs font-semibold text-white transition-colors hover:bg-[#92400E] disabled:opacity-50"
            >
              {t.btnSubmitDispute}
            </button>
            {dispErr && (
              <p role="alert" className="rounded-lg bg-[#FEE2E2] px-3 py-2 text-xs text-[#991B1B]">
                {dispErr}
              </p>
            )}
            {dispOut && (
              <pre className="max-h-32 overflow-auto rounded-lg border border-[#E2E8F0] bg-white p-2.5 font-mono text-[11px] text-[#0F2942]">
                {dispOut}
              </pre>
            )}
          </form>
        </div>

        {inboxErr && (
          <p role="alert" className="mt-4 rounded-lg bg-[#FEE2E2] px-3 py-2 text-xs text-[#991B1B]">
            {inboxErr}
          </p>
        )}
        {inboxMsgs && (
          <div className="mt-5 rounded-xl border border-[#E2E8F0] bg-[#F7F9FC] p-4">
            <h3 className="mb-2 text-xs font-semibold text-[#0F2942]">
              {t.inboxHeading(inboxHandle, inboxMsgs.length)}
            </h3>
            {inboxMsgs.length === 0 ? (
              <p className="text-xs text-[#4A6178]">{t.inboxEmpty}</p>
            ) : (
              <ul className="space-y-2 text-xs">
                {inboxMsgs.map((m) => (
                  <li
                    key={m.msg_id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#E2E8F0] bg-white px-3.5 py-2.5"
                  >
                    <span>
                      <strong className="font-mono text-[#0F2942]">{m.event_type}</strong> —{" "}
                      <span className="text-[#334E68]">{m.summary}</span>
                    </span>
                    <span className="font-mono text-[#4A6178]">{m.created_at_utc}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>

      {/* RTI & Land Overview Cards */}
      <div className="grid gap-5 md:grid-cols-2">
        <section
          ref={rtiRef}
          className={`btl-card p-6 ${focusSection === "rti" ? "ring-2 ring-[#0F2942]/20" : ""}`}
        >
          <h2 className="text-base font-semibold text-[#0F2942]">{t.rtiOverviewTitle}</h2>
          <p className="mt-2 text-sm leading-relaxed text-[#4A6178]">
            {t.rtiOverviewBody} <strong className="text-[#0F2942]">{t.rtiOverviewStrong}</strong>.
          </p>
          <div className="mt-4 flex flex-wrap gap-2 text-xs">
            <span className="rounded-full bg-[#FEF3C7] px-3 py-1 font-medium text-[#92400E]">
              {t.alertLabels.RTI_overdue_30d}
            </span>
            <span className="rounded-full bg-[#FEF3C7] px-3 py-1 font-medium text-[#92400E]">
              {t.alertLabels.RTI_responded_late}
            </span>
          </div>
        </section>

        <section
          ref={landRef}
          className={`btl-card p-6 ${focusSection === "land" ? "ring-2 ring-[#0F2942]/20" : ""}`}
        >
          <h2 className="text-base font-semibold text-[#0F2942]">{t.landOverviewTitle}</h2>
          <p className="mt-2 text-sm leading-relaxed text-[#4A6178]">{t.landOverviewBody}</p>
          <div className="mt-4 flex flex-wrap gap-2 text-xs">
            <span className="rounded-full bg-[#E6F4F0] px-3 py-1 font-medium text-[#0B5D48]">
              {t.landTagChain}
            </span>
            <span className="rounded-full bg-[#FEE2E2] px-3 py-1 font-medium text-[#991B1B]">
              {t.landTagConflict}
            </span>
          </div>
        </section>
      </div>

      {/* Record History & Proof File Lookup */}
      <section className="btl-card p-6">
        <div className="border-b border-[#E2E8F0] pb-4">
          <h2 className="text-lg font-semibold text-[#0F2942]">{t.lookupTitle}</h2>
          <p className="mt-1 text-sm text-[#4A6178]">{t.lookupSub}</p>
        </div>

        <div className="mt-4 grid gap-3 lg:grid-cols-2">
          <div className="flex gap-2">
            <input
              value={lookupRef}
              onChange={(e) => setLookupRef(e.target.value)}
              placeholder="urn:btl:cert:..."
              aria-label="Record reference lookup"
              className="focus-ring flex-1 rounded-lg border border-[#CBD5E1] bg-[#F7F9FC] px-3 py-2 font-mono text-xs text-[#0F2942]"
            />
            <button
              type="button"
              onClick={() => void handleLookupHistory()}
              disabled={!lookupRef.trim()}
              className="focus-ring inline-flex h-10 shrink-0 items-center rounded-lg bg-[#0F2942] px-3.5 text-xs font-semibold text-white transition-colors hover:bg-[#163656] disabled:opacity-50"
            >
              {t.btnGetHistory}
            </button>
          </div>
          <div className="flex flex-wrap gap-2 sm:flex-nowrap">
            <input
              value={lookupEventId}
              onChange={(e) => setLookupEventId(e.target.value)}
              placeholder="evt-..."
              aria-label="Event ID proof lookup"
              className="focus-ring min-w-0 flex-1 rounded-lg border border-[#CBD5E1] bg-[#F7F9FC] px-3 py-2 font-mono text-xs text-[#0F2942]"
            />
            <button
              type="button"
              onClick={() => void handleFetchProof()}
              disabled={!lookupEventId.trim()}
              className="focus-ring inline-flex h-10 shrink-0 items-center rounded-lg border border-[#CBD5E1] bg-white px-3 text-xs font-semibold text-[#0F2942] transition-colors hover:bg-[#F1F5F9] disabled:opacity-50"
            >
              {t.btnGetLogProof}
            </button>
            <button
              type="button"
              onClick={() => void handleFetchBundle()}
              disabled={!lookupEventId.trim()}
              className="focus-ring inline-flex h-10 shrink-0 items-center rounded-lg bg-[#0E7A5F] px-3 text-xs font-semibold text-white transition-colors hover:bg-[#0B5D48] disabled:opacity-50"
            >
              {t.btnGetProofFile}
            </button>
          </div>
        </div>

        {lookupErr && (
          <p role="alert" className="mt-3 rounded-lg bg-[#FEE2E2] px-3 py-2 text-xs text-[#991B1B]">
            {lookupErr}
          </p>
        )}

        {lookupOut && (
          <div className="mt-4 rounded-xl border border-[#E2E8F0]">
            <button
              type="button"
              aria-expanded={lookupOpen}
              onClick={() => setLookupOpen((prev) => !prev)}
              className="focus-ring flex w-full items-center justify-between px-4 py-2.5 text-left text-xs font-semibold text-[#334E68] hover:bg-[#F7F9FC]"
            >
              <span>{t.rawJsonToggle}</span>
              <span className="font-mono text-[11px]">
                {lookupOpen ? t.hideLabel : t.showLabel}
              </span>
            </button>
            {lookupOpen && (
              <pre className="max-h-72 overflow-auto border-t border-[#E2E8F0] bg-[#F7F9FC] p-3.5 font-mono text-[11px] text-[#0F2942]">
                {lookupOut}
              </pre>
            )}
          </div>
        )}
      </section>
    </div>
  );
};

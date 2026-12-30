import React, { useState } from "react";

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

export const DemoConsoleView: React.FC<{ isOnline: boolean }> = ({ isOnline }) => {
  const [health, setHealth] = useState<DeptHealth | null>(null);
  const [healthLoading, setHealthLoading] = useState(false);

  // MH Revenue issuance form
  const [recordType, setRecordType] = useState("income_certificate");
  const [inboxHandle, setInboxHandle] = useState("citizen-demo-01");
  const [band, setBand] = useState("SYNTH_BAND_A");
  const [subClass, setSubClass] = useState("NORMAL");
  const [issueOut, setIssueOut] = useState<string | null>(null);
  const [issueErr, setIssueErr] = useState<string | null>(null);

  // Mock Citizen Inbox (COMP-12)
  const [inboxMsgs, setInboxMsgs] = useState<InboxMessage[] | null>(null);
  const [inboxErr, setInboxErr] = useState<string | null>(null);

  // Citizen Dispute helper
  const [dispRef, setDispRef] = useState("");
  const [dispEventId, setDispEventId] = useState("");
  const [dispReason, setDispReason] = useState("FACTUAL_ERROR");
  const [dispOut, setDispOut] = useState<string | null>(null);
  const [dispErr, setDispErr] = useState<string | null>(null);

  // Proof download / history lookup (shared across MH Revenue / RTI / Land)
  const [lookupRef, setLookupRef] = useState("");
  const [lookupEventId, setLookupEventId] = useState("");
  const [lookupOut, setLookupOut] = useState<string | null>(null);
  const [lookupErr, setLookupErr] = useState<string | null>(null);

  const checkHealth = async () => {
    setHealthLoading(true);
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
      if (typeof json.record_ref === "string") setDispRef(json.record_ref);
      if (typeof json.record_ref === "string") setLookupRef(json.record_ref);
      if (typeof json.event_id === "string") {
        setDispEventId(json.event_id);
        setLookupEventId(json.event_id);
      }
    } catch (err) {
      setIssueErr(
        err instanceof Error ? err.message : "Could not reach MH Revenue service (/api/rev)."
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
      setInboxErr(err instanceof Error ? err.message : "Could not load mock citizen inbox.");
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
    } catch (err) {
      setLookupErr(err instanceof Error ? err.message : "Proof lookup failed.");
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
    } catch (err) {
      setLookupErr(err instanceof Error ? err.message : "DM-12 bundle download failed.");
    }
  };

  const badgeTone = (status: string) =>
    status === "Ready"
      ? "bg-[#E6F4F0] text-[#0E7A5F] border-[#0E7A5F]/30"
      : "bg-[#FEF3C7] text-[#92400E] border-[#B45309]/30";

  return (
    <div className="space-y-6">
      {/* Header & Local Service Probes */}
      <section className="rounded-xl border border-[#E2E8F0] bg-white p-5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-[#0F2942]">
              Civic Demo Console (Workflow-Inspired Synthetic Models)
            </h2>
            <p className="text-xs text-[#334E68]">
              Routes through same-origin Vite proxies (<span className="font-mono">/api/btl</span>,{" "}
              <span className="font-mono">/api/rev</span>, <span className="font-mono">/api/rti</span>,{" "}
              <span className="font-mono">/api/land</span>) keeping{" "}
              <span className="font-mono">connect-src &apos;self&apos;</span> strict. Not connected
              to any live government portal.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void checkHealth()}
            disabled={healthLoading}
            className="focus-ring rounded-lg bg-[#0F2942] px-4 py-2 text-xs font-semibold text-white hover:bg-[#193b5c] disabled:opacity-60"
          >
            {healthLoading ? "Probing…" : "Check Local Services"}
          </button>
        </div>

        {!isOnline && (
          <p className="mt-3 rounded-lg border border-[#B45309]/30 bg-[#FEF3C7] px-3 py-2 text-xs text-[#92400E]">
            Browser reports offline mode. Demo Console actions require running local TB-1 / TB-2
            services.
          </p>
        )}

        {health && (
          <div className="mt-3 grid gap-2 sm:grid-cols-4">
            {[
              { label: "TB-2 Core (8000)", val: health.btl },
              { label: "TB-1 MH Revenue (8201)", val: health.rev },
              { label: "TB-1 RTI (8202)", val: health.rti },
              { label: "TB-1 Land (8203)", val: health.land },
            ].map((s) => (
              <div
                key={s.label}
                className="flex items-center justify-between rounded-lg border border-[#E2E8F0] bg-[#F7F9FC] px-3 py-2 text-xs"
              >
                <span className="font-medium text-[#0F2942]">{s.label}</span>
                <span className={`rounded-full border px-2 py-0.5 font-semibold ${badgeTone(s.val)}`}>
                  {s.val}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* MH Revenue (Aaple Sarkar-style) */}
      <section className="rounded-xl border border-[#E2E8F0] bg-white p-5 shadow-xs">
        <div className="border-b border-[#E2E8F0] pb-3">
          <h3 className="text-base font-semibold text-[#0F2942]">
            1. MH Revenue <span className="font-normal text-[#334E68]">(Aaple Sarkar-style synthetic workflow)</span>
          </h3>
          <p className="mt-0.5 text-xs text-[#334E68]">
            Issue synthetic Income / Domicile / Caste certificates, read off-log mock citizen inbox
            (COMP-12), or submit a holder-key-bound citizen dispute. Lifecycle actions
            (Correction v2, Revocation, Reinstatement) run via the backend workflow API and{" "}
            <span className="font-mono">scripts/simulate_faults.py</span>, then appear live in
            lineage lookup below.
          </p>
        </div>

        <div className="mt-4 grid gap-5 lg:grid-cols-2">
          <form onSubmit={(e) => void handleIssue(e)} className="space-y-3 rounded-lg border border-[#E2E8F0] bg-[#F7F9FC] p-4">
            <h4 className="text-sm font-semibold text-[#0F2942]">Issue Synthetic Certificate</h4>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="text-xs font-medium text-[#334E68]">
                Record Type
                <select
                  value={recordType}
                  onChange={(e) => setRecordType(e.target.value)}
                  className="focus-ring mt-1 w-full rounded border border-[#E2E8F0] bg-white px-2 py-1.5 text-xs text-[#0F2942]"
                >
                  <option value="income_certificate">income_certificate</option>
                  <option value="domicile_certificate">domicile_certificate</option>
                  <option value="caste_certificate">caste_certificate</option>
                </select>
              </label>
              <label className="text-xs font-medium text-[#334E68]">
                Submission Class
                <select
                  value={subClass}
                  onChange={(e) => setSubClass(e.target.value)}
                  className="focus-ring mt-1 w-full rounded border border-[#E2E8F0] bg-white px-2 py-1.5 text-xs text-[#0F2942]"
                >
                  <option value="NORMAL">NORMAL</option>
                  <option value="LATE_SUBMISSION">LATE_SUBMISSION</option>
                  <option value="BACKFILL">BACKFILL</option>
                </select>
              </label>
              <label className="text-xs font-medium text-[#334E68]">
                Mock Inbox Handle
                <input
                  value={inboxHandle}
                  onChange={(e) => setInboxHandle(e.target.value)}
                  className="focus-ring mt-1 w-full rounded border border-[#E2E8F0] bg-white px-2 py-1.5 font-mono text-xs text-[#0F2942]"
                />
              </label>
              <label className="text-xs font-medium text-[#334E68]">
                Synthetic Band
                <input
                  value={band}
                  onChange={(e) => setBand(e.target.value)}
                  className="focus-ring mt-1 w-full rounded border border-[#E2E8F0] bg-white px-2 py-1.5 font-mono text-xs text-[#0F2942]"
                />
              </label>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="submit"
                className="focus-ring rounded-lg bg-[#0E7A5F] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#0B5D48]"
              >
                Issue Certificate (TB-1)
              </button>
              <button
                type="button"
                onClick={() => void handleLoadInbox()}
                className="focus-ring rounded-lg border border-[#334E68]/30 bg-white px-3.5 py-2 text-xs font-semibold text-[#334E68] hover:bg-[#F7F9FC]"
              >
                View Mock Inbox (COMP-12)
              </button>
            </div>
            {issueErr && (
              <p role="alert" className="rounded bg-[#FEE2E2] p-2 text-xs text-[#991B1B]">
                {issueErr}
              </p>
            )}
            {issueOut && (
              <pre className="max-h-40 overflow-auto rounded border border-[#E2E8F0] bg-white p-2 font-mono text-[11px] text-[#0F2942]">
                {issueOut}
              </pre>
            )}
          </form>

          <form onSubmit={(e) => void handleDispute(e)} className="space-y-3 rounded-lg border border-[#E2E8F0] bg-[#F7F9FC] p-4">
            <h4 className="text-sm font-semibold text-[#0F2942]">
              Raise Citizen Dispute (holder_pubkey_sha256 bound)
            </h4>
            <label className="block text-xs font-medium text-[#334E68]">
              Record Ref
              <input
                value={dispRef}
                onChange={(e) => setDispRef(e.target.value)}
                placeholder="urn:btl:cert:..."
                className="focus-ring mt-1 w-full rounded border border-[#E2E8F0] bg-white px-2 py-1.5 font-mono text-xs text-[#0F2942]"
              />
            </label>
            <label className="block text-xs font-medium text-[#334E68]">
              Target Event ID
              <input
                value={dispEventId}
                onChange={(e) => setDispEventId(e.target.value)}
                placeholder="evt-..."
                className="focus-ring mt-1 w-full rounded border border-[#E2E8F0] bg-white px-2 py-1.5 font-mono text-xs text-[#0F2942]"
              />
            </label>
            <label className="block text-xs font-medium text-[#334E68]">
              Reason Code
              <select
                value={dispReason}
                onChange={(e) => setDispReason(e.target.value)}
                className="focus-ring mt-1 w-full rounded border border-[#E2E8F0] bg-white px-2 py-1.5 font-mono text-xs text-[#0F2942]"
              >
                <option value="FACTUAL_ERROR">FACTUAL_ERROR</option>
                <option value="UNAUTHORIZED_ISSUE">UNAUTHORIZED_ISSUE</option>
                <option value="ALTERED_CONTENT">ALTERED_CONTENT</option>
                <option value="MISSING_RECORD">MISSING_RECORD</option>
                <option value="DUPLICATE_ISSUE">DUPLICATE_ISSUE</option>
                <option value="PROCEDURAL_LAPSE">PROCEDURAL_LAPSE</option>
              </select>
            </label>
            <button
              type="submit"
              disabled={!dispRef.trim() || !dispEventId.trim()}
              className="focus-ring rounded-lg bg-[#B45309] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#92400E] disabled:opacity-50"
            >
              Submit Signed Dispute
            </button>
            {dispErr && (
              <p role="alert" className="rounded bg-[#FEE2E2] p-2 text-xs text-[#991B1B]">
                {dispErr}
              </p>
            )}
            {dispOut && (
              <pre className="max-h-32 overflow-auto rounded border border-[#E2E8F0] bg-white p-2 font-mono text-[11px] text-[#0F2942]">
                {dispOut}
              </pre>
            )}
          </form>
        </div>

        {/* Mock Citizen Inbox Results */}
        {inboxErr && (
          <p role="alert" className="mt-3 rounded bg-[#FEE2E2] p-2 text-xs text-[#991B1B]">
            {inboxErr}
          </p>
        )}
        {inboxMsgs && (
          <div className="mt-4 rounded-lg border border-[#E2E8F0] p-3">
            <h4 className="mb-2 text-xs font-semibold text-[#0F2942]">
              Off-Log Mock Citizen Inbox ({inboxHandle}) — {inboxMsgs.length} message(s)
            </h4>
            {inboxMsgs.length === 0 ? (
              <p className="text-xs text-[#334E68]">No local TB-1 alerts for this handle yet.</p>
            ) : (
              <ul className="space-y-1.5 text-xs">
                {inboxMsgs.map((m) => (
                  <li
                    key={m.msg_id}
                    className="flex flex-wrap justify-between gap-2 rounded bg-[#F7F9FC] px-3 py-2"
                  >
                    <span>
                      <strong className="font-mono">{m.event_type}</strong> — {m.summary}
                    </span>
                    <span className="font-mono text-[#334E68]">{m.created_at_utc}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>

      {/* RTI & Land Overview Cards + Live TB-2 Lookup */}
      <div className="grid gap-4 md:grid-cols-2">
        <section className="rounded-xl border border-[#E2E8F0] bg-white p-5 shadow-xs">
          <h3 className="text-base font-semibold text-[#0F2942]">
            2. RTI Online MH v2.0-style Workflow
          </h3>
          <p className="mt-1 text-xs leading-relaxed text-[#334E68]">
            Logs procedural events only (receipt, assignment, transfer, response, appeal) with{" "}
            <strong>zero RTI question or reply text</strong> stored in the log. Monitors emit
            factual deadline flags:
          </p>
          <div className="mt-3 flex flex-wrap gap-2 text-xs">
            <span className="rounded-full border border-[#B45309]/40 bg-[#FEF3C7] px-2.5 py-0.5 font-semibold text-[#92400E]">
              RTI_overdue_30d
            </span>
            <span className="rounded-full border border-[#B45309]/40 bg-[#FEF3C7] px-2.5 py-0.5 font-semibold text-[#92400E]">
              RTI_responded_late
            </span>
          </div>
        </section>

        <section className="rounded-xl border border-[#E2E8F0] bg-white p-5 shadow-xs">
          <h3 className="text-base font-semibold text-[#0F2942]">
            3. Mahabhumi e-Ferfar-style Land Workflow
          </h3>
          <p className="mt-1 text-xs leading-relaxed text-[#334E68]">
            Tracks multi-authority hand-off chains (registration → initiation → notice → objection
            → certification → RoR update). Enforces single active ownership record per HMAC parcel
            tag (<strong>HTTP 409 conflict</strong> on duplicate active parcel; sequential resale
            transfer is post-MVP).
          </p>
        </section>
      </div>

      {/* Shared TB-2 Lineage & Inclusion Proof Inspector */}
      <section className="rounded-xl border border-[#E2E8F0] bg-white p-5 shadow-xs">
        <h3 className="text-base font-semibold text-[#0F2942]">
          Live TB-2 Lineage &amp; Proof Lookup
        </h3>
        <div className="mt-3 grid gap-3 md:grid-cols-2">
          <div className="flex gap-2">
            <input
              value={lookupRef}
              onChange={(e) => setLookupRef(e.target.value)}
              placeholder="record_ref (e.g. urn:btl:cert:...)"
              aria-label="Record reference lookup"
              className="focus-ring flex-1 rounded border border-[#E2E8F0] bg-[#F7F9FC] px-2.5 py-1.5 font-mono text-xs text-[#0F2942]"
            />
            <button
              type="button"
              onClick={() => void handleLookupHistory()}
              disabled={!lookupRef.trim()}
              className="focus-ring rounded-lg bg-[#0F2942] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#193b5c] disabled:opacity-50"
            >
              Get History
            </button>
          </div>
          <div className="flex gap-2">
            <input
              value={lookupEventId}
              onChange={(e) => setLookupEventId(e.target.value)}
              placeholder="event_id (e.g. evt-...)"
              aria-label="Event ID proof lookup"
              className="focus-ring flex-1 rounded border border-[#E2E8F0] bg-[#F7F9FC] px-2.5 py-1.5 font-mono text-xs text-[#0F2942]"
            />
            <button
              type="button"
              onClick={() => void handleFetchProof()}
              disabled={!lookupEventId.trim()}
              className="focus-ring rounded-lg border border-[#0F2942]/30 bg-white px-3 py-1.5 text-xs font-semibold text-[#0F2942] hover:bg-[#F7F9FC] disabled:opacity-50"
            >
              Get Proof
            </button>
            <button
              type="button"
              onClick={() => void handleFetchBundle()}
              disabled={!lookupEventId.trim()}
              className="focus-ring rounded-lg bg-[#0E7A5F] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#0B5D48] disabled:opacity-50"
            >
              Get DM-12 Bundle
            </button>
          </div>
        </div>
        {lookupErr && (
          <p role="alert" className="mt-3 rounded bg-[#FEE2E2] p-2 text-xs text-[#991B1B]">
            {lookupErr}
          </p>
        )}
        {lookupOut && (
          <pre className="mt-3 max-h-72 overflow-auto rounded-lg border border-[#E2E8F0] bg-[#F7F9FC] p-3 font-mono text-[11px] text-[#0F2942]">
            {lookupOut}
          </pre>
        )}
      </section>
    </div>
  );
};

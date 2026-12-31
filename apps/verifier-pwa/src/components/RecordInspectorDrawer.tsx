import React, { useEffect, useState } from "react";
import { demoFetch } from "../lib/demoSession";
import type { LedgerRow } from "../lib/publicLedger";

interface SandboxField {
  key: string;
  label: string;
  value: string;
  original_value: string;
  changed: boolean;
}

interface SandboxResponse {
  verdict: "MATCH" | "TAMPERED" | "DELETED" | "BACKDATED";
  plain_title: string;
  plain_summary: string;
  plain_why: string;
  department_db: {
    present: boolean;
    fields: SandboxField[];
  };
  public_log: {
    sealed_date: string;
    signed_by: string;
    witnesses_agreed: number;
    commitment_short: string;
    leaf_index: number;
    event_id: string;
    expected_note: string;
  };
  monitor_alert: {
    alert_code: string;
    severity: string;
    mismatch_summary: string;
  } | null;
}

interface RecordInspectorDrawerProps {
  row: LedgerRow;
  witnessesAgreed: number;
  onClose: () => void;
  onInspectProof?: ((eventId: string | null, recordRef: string | null) => void) | undefined;
}

export const RecordInspectorDrawer: React.FC<RecordInspectorDrawerProps> = ({
  row,
  witnessesAgreed,
  onClose,
  onInspectProof,
}) => {
  const [sandbox, setSandbox] = useState<SandboxResponse | null>(null);
  const [sandboxBusy, setSandboxBusy] = useState(false);
  const [sandboxErr, setSandboxErr] = useState<string | null>(null);
  const [editedVal, setEditedVal] = useState("SYNTH_BAND_Z");
  const [techOpen, setTechOpen] = useState(false);

  useEffect(() => {
    setSandbox(null);
    setSandboxErr(null);
    setTechOpen(false);
    setEditedVal(
      row.department === "rti"
        ? "SYNTH_ALTERED_REPLY"
        : row.department === "land"
          ? "DEMO-SURVEY-999/Z"
          : "SYNTH_BAND_Z"
    );
  }, [row.recordRef, row.department]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const sandboxDomain =
    row.department === "rti" ? "rti" : row.department === "land" ? "land" : "certificate";

  const runSandbox = async (action: "clean" | "edit" | "delete" | "backdate") => {
    setSandboxBusy(true);
    setSandboxErr(null);
    try {
      const res = await demoFetch(
        "/api/rev",
        "/dept/audit-sandbox/compare",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            domain: sandboxDomain,
            action,
            ...(action === "edit" ? { edited_value: editedVal } : {}),
          }),
        },
        "auditor"
      );
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { message?: string };
        setSandboxErr(
          res.status === 403
            ? "Interactive sandbox test is disabled in this environment."
            : body.message ?? `Sandbox check failed (HTTP ${res.status}).`
        );
        return;
      }
      const data = (await res.json()) as SandboxResponse;
      setSandbox(data);
    } catch {
      setSandboxErr("Could not reach the sandbox comparison service.");
    } finally {
      setSandboxBusy(false);
    }
  };

  // Resolve top status banner from sandbox (if user tested an edit) or live row
  const activeAlert = sandbox?.monitor_alert ?? row.alerts[0] ?? null;
  const verdictKind = sandbox
    ? sandbox.verdict
    : row.alerts.length > 0
      ? (row.alerts[0]?.severity ?? "").toUpperCase() === "CRITICAL"
        ? "TAMPERED"
        : "WARN"
      : "MATCH";

  const bannerTone =
    verdictKind === "MATCH"
      ? "border-[#0E7A5F]/35 bg-[#E6F4F0] text-[#0B5D48]"
      : verdictKind === "WARN"
        ? "border-[#B45309]/35 bg-[#FEF3C7] text-[#92400E]"
        : "border-[#B91C1C]/40 bg-[#FEE2E2] text-[#991B1B]";

  const bannerTitle = sandbox
    ? sandbox.plain_title
    : row.alerts.length > 0
      ? row.checkLabel
      : "Matches Public Log";

  const bannerSummary = sandbox
    ? sandbox.plain_summary
    : row.alerts.length > 0
      ? row.alerts[0]?.mismatch_summary ?? "This record needs attention from an auditor."
      : "No mismatches reported between the department database and the public log.";

  const dbFields = sandbox
    ? sandbox.department_db.fields
    : [
        {
          key: "record_type",
          label: "Record Type",
          value: row.shortTitle,
          original_value: row.shortTitle,
          changed: false,
        },
        {
          key: "status",
          label: "Current Status",
          value: row.statusLabel,
          original_value: row.statusLabel,
          changed: false,
        },
        {
          key: "logged_date",
          label: "Last Logged Date",
          value: row.lastLoggedDate,
          original_value: row.lastLoggedDate,
          changed: false,
        },
      ];

  return (
    <div
      data-testid="record-inspector-drawer"
      role="dialog"
      aria-modal="false"
      aria-label={`Inspect ${row.shortTitle}`}
      className="btl-reveal rounded-2xl border-2 border-[#0F2942] bg-white shadow-xl"
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#D6E0EB] bg-[#F7F9FC] px-5 py-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-base font-bold text-[#0F2942]">{row.shortTitle}</h2>
            <span className="rounded-full bg-[#E6EDF5] px-2.5 py-0.5 text-[11px] font-semibold text-[#0F2942]">
              {row.departmentLabel}
            </span>
          </div>
          <p className="mt-0.5 truncate font-mono text-[11px] text-[#4A6178]">{row.recordRef}</p>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="focus-ring rounded-lg border border-[#B6C6D8] bg-white px-3 py-1.5 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9]"
        >
          Close ✕
        </button>
      </div>

      <div className="space-y-5 p-5">
        {/* Verdict Banner */}
        <div className={`rounded-xl border px-4 py-3 ${bannerTone}`}>
          <div className="flex items-center gap-2 text-sm font-bold">
            <span aria-hidden="true">{verdictKind === "MATCH" ? "✓" : verdictKind === "WARN" ? "▲" : "✕"}</span>
            <span>{bannerTitle}</span>
          </div>
          <p className="mt-1 text-xs leading-relaxed opacity-95">{bannerSummary}</p>
          {sandbox?.plain_why && (
            <p className="mt-1.5 text-xs font-medium opacity-90">
              <strong>Why it was caught:</strong> {sandbox.plain_why}
            </p>
          )}
        </div>

        {/* Side-by-Side Comparison: Department Database (Live) vs. Public Log (Locked Copy) */}
        <div className="grid gap-4 md:grid-cols-2">
          <section
            className={`rounded-xl border-2 p-4 ${
              sandbox && sandbox.verdict !== "MATCH"
                ? "border-[#B91C1C]/45 bg-[#FEE2E2]/25"
                : "border-[#D6E0EB] bg-white"
            }`}
          >
            <div className="mb-3 flex items-center justify-between gap-2 border-b border-[#D6E0EB] pb-2">
              <h3 className="text-xs font-bold uppercase tracking-wide text-[#0F2942]">
                Department Database (Live)
              </h3>
              {sandbox && !sandbox.department_db.present && (
                <span className="rounded bg-[#B91C1C] px-2 py-0.5 text-[10px] font-bold text-white">
                  ROW MISSING
                </span>
              )}
            </div>
            <dl className="space-y-2.5 text-xs">
              {dbFields.map((f) => (
                <div
                  key={f.key}
                  className={`rounded-lg px-2.5 py-1.5 ${
                    f.changed ? "border border-[#B91C1C]/35 bg-[#FEE2E2]" : "bg-[#F7F9FC]"
                  }`}
                >
                  <dt className="text-[11px] font-medium text-[#4A6178]">{f.label}</dt>
                  <dd className={`mt-0.5 font-semibold ${f.changed ? "text-[#991B1B]" : "text-[#0F2942]"}`}>
                    {f.value}
                    {f.changed && f.original_value !== f.value && (
                      <span className="ml-2 font-normal text-[#7F1D1D] line-through">
                        {f.original_value}
                      </span>
                    )}
                  </dd>
                </div>
              ))}
            </dl>
          </section>

          <section className="rounded-xl border-2 border-[#0E7A5F]/35 bg-[#E6F4F0]/25 p-4">
            <div className="mb-3 flex items-center justify-between gap-2 border-b border-[#0E7A5F]/20 pb-2">
              <h3 className="text-xs font-bold uppercase tracking-wide text-[#0B5D48]">
                Public Log (Locked Copy)
              </h3>
              <span className="rounded-full bg-white px-2 py-0.5 text-[10px] font-bold text-[#0B5D48]">
                Read-only
              </span>
            </div>
            <dl className="space-y-2.5 text-xs">
              <div className="rounded-lg bg-white/85 px-2.5 py-1.5">
                <dt className="text-[11px] font-medium text-[#4A6178]">Sealed Date</dt>
                <dd className="mt-0.5 font-semibold text-[#0F2942]">
                  {sandbox ? sandbox.public_log.sealed_date : row.lastLoggedDate}
                </dd>
              </div>
              <div className="rounded-lg bg-white/85 px-2.5 py-1.5">
                <dt className="text-[11px] font-medium text-[#4A6178]">Signed By</dt>
                <dd className="mt-0.5 font-semibold text-[#0F2942]">
                  {sandbox ? sandbox.public_log.signed_by : row.signedByLabel}
                </dd>
              </div>
              <div className="rounded-lg bg-white/85 px-2.5 py-1.5">
                <dt className="text-[11px] font-medium text-[#4A6178]">Independent Witnesses</dt>
                <dd className="mt-0.5 font-semibold text-[#0B5D48]">
                  {sandbox ? sandbox.public_log.witnesses_agreed : witnessesAgreed} of 3 agreed
                </dd>
              </div>
              {sandbox && (
                <div className="rounded-lg bg-white/85 px-2.5 py-1.5">
                  <dt className="text-[11px] font-medium text-[#4A6178]">Locked Seal Check</dt>
                  <dd className="mt-0.5 text-[11px] text-[#334E68]">{sandbox.public_log.expected_note}</dd>
                </div>
              )}
              {row.department === "rti" && (
                <p className="rounded-lg border border-[#0E7A5F]/20 bg-white px-2.5 py-1.5 text-[11px] text-[#0B5D48]">
                  No question or reply text is stored in the public log — only a sealed fingerprint.
                </p>
              )}
            </dl>
          </section>
        </div>

        {/* Sandbox Interactive Integrity Test (runs real COMP-09 on isolated temp DB) */}
        <div className="rounded-xl border border-[#D6E0EB] bg-[#F7F9FC] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-bold text-[#0F2942]">
                Test What Happens If Someone Tampers With This Record
              </h3>
              <p className="text-[11px] text-[#4A6178]">
                Runs the real monitor on an isolated sandbox copy — your real seeded records are never changed.
              </p>
            </div>
            <span className="rounded-full bg-[#FEF3C7] px-2.5 py-0.5 text-[10px] font-bold text-[#92400E]">
              Sandbox Copy
            </span>
          </div>

          <div className="mt-3 flex flex-wrap items-end gap-2">
            <label htmlFor="sandbox-edit-value" className="text-[11px] font-medium text-[#334E68]">
              Fake DB Value
              <input
                id="sandbox-edit-value"
                name="sandbox_edit_value"
                value={editedVal}
                onChange={(e) => setEditedVal(e.target.value)}
                className="focus-ring mt-1 block w-44 rounded-lg border border-[#B6C6D8] bg-white px-2.5 py-1.5 font-mono text-xs text-[#0F2942]"
              />
            </label>
            <button
              type="button"
              disabled={sandboxBusy}
              onClick={() => void runSandbox("edit")}
              className="focus-ring btl-btn-tactile inline-flex h-8 items-center rounded-lg border border-[#B91C1C]/40 bg-[#FEE2E2] px-3 text-xs font-semibold text-[#991B1B] hover:bg-[#FECACA] disabled:opacity-50"
            >
              {sandboxBusy ? "Checking…" : "Edit Value in DB"}
            </button>
            <button
              type="button"
              disabled={sandboxBusy}
              onClick={() => void runSandbox("delete")}
              className="focus-ring btl-btn-tactile inline-flex h-8 items-center rounded-lg border border-[#B91C1C]/40 bg-white px-3 text-xs font-semibold text-[#991B1B] hover:bg-[#FEE2E2] disabled:opacity-50"
            >
              Delete from DB
            </button>
            <button
              type="button"
              disabled={sandboxBusy}
              onClick={() => void runSandbox("backdate")}
              className="focus-ring btl-btn-tactile inline-flex h-8 items-center rounded-lg border border-[#B45309]/40 bg-[#FEF3C7] px-3 text-xs font-semibold text-[#92400E] hover:bg-[#FDE68A] disabled:opacity-50"
            >
              Backdate Date
            </button>
            {sandbox && (
              <button
                type="button"
                disabled={sandboxBusy}
                onClick={() => void runSandbox("clean")}
                className="focus-ring btl-btn-tactile inline-flex h-8 items-center rounded-lg border border-[#0E7A5F]/40 bg-[#E6F4F0] px-3 text-xs font-semibold text-[#0B5D48] hover:bg-[#D1EBE3] disabled:opacity-50"
              >
                Reset
              </button>
            )}
          </div>
          {sandboxErr && (
            <p role="status" className="mt-2 text-xs text-[#92400E]">
              {sandboxErr}
            </p>
          )}
        </div>

        {/* Version History Timeline (nothing is ever erased) */}
        <div>
          <h3 className="mb-2 text-xs font-bold uppercase tracking-wide text-[#4A6178]">
            Version History (Never Overwritten)
          </h3>
          <ol className="flex flex-wrap items-center gap-2 text-xs">
            {row.timeline.map((step, idx) => (
              <li key={`${step.eventId}-${idx}`} className="inline-flex items-center gap-1.5">
                <span className="inline-flex items-center gap-1.5 rounded-full border border-[#D6E0EB] bg-[#F7F9FC] px-3 py-1 font-medium text-[#0F2942]">
                  <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-[#0E7A5F]" />
                  <span>{step.label}</span>
                  <span className="text-[10px] text-[#4A6178]">{step.date}</span>
                </span>
                {idx < row.timeline.length - 1 && (
                  <span aria-hidden="true" className="hidden text-[#94A3B8] sm:inline">→</span>
                )}
              </li>
            ))}
          </ol>
        </div>

        {/* Collapsed Technical Proof (for engineers & strict crypto judges) */}
        <div className="border-t border-[#D6E0EB] pt-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <button
              type="button"
              aria-expanded={techOpen}
              onClick={() => setTechOpen((p) => !p)}
              className="focus-ring text-xs font-semibold text-[#334E68] hover:text-[#0F2942]"
            >
              {techOpen ? "Hide Technical Proof ▲" : "Technical Proof (for engineers) ▼"}
            </button>
            {onInspectProof && (
              <button
                type="button"
                onClick={() => onInspectProof(row.latestEventId, row.recordRef)}
                className="focus-ring text-xs font-semibold text-[#0E7A5F] hover:underline"
              >
                Open Raw Proof File →
              </button>
            )}
          </div>
          {techOpen && (
            <div className="btl-menu-drop mt-2.5 space-y-1.5 rounded-lg border border-[#D6E0EB] bg-[#F7F9FC] p-3 font-mono text-[11px] text-[#0F2942]">
              <div>
                <strong>leaf_index:</strong>{" "}
                {sandbox ? sandbox.public_log.leaf_index : row.latestLeafIndex}
              </div>
              <div>
                <strong>event_id:</strong>{" "}
                {sandbox ? sandbox.public_log.event_id : row.latestEventId}
              </div>
              <div>
                <strong>commitment:</strong>{" "}
                {sandbox ? sandbox.public_log.commitment_short : row.commitmentShort}
              </div>
              {activeAlert && (
                <div>
                  <strong>monitor_code:</strong> {activeAlert.alert_code} ({activeAlert.severity ?? "MEDIUM"})
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

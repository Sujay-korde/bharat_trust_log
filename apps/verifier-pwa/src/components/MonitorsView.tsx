import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useI18n } from "../i18n/I18nContext";
import {
  fetchAuditLedger,
  type LedgerAlert,
  type LedgerDepartment,
  type LedgerRow,
  type LedgerSnapshot,
} from "../lib/publicLedger";
import { InsiderAttackLab } from "./InsiderAttackLab";
import { MeasuredScaleCard } from "./MeasuredScaleCard";
import { RecordInspectorDrawer } from "./RecordInspectorDrawer";

type LedgerFilter = "all" | "attention" | LedgerDepartment;

interface MonitorsViewProps {
  focusLab?: boolean;
  onInspectProof?: (eventId: string | null, recordRef: string | null) => void;
}

function checkPillClass(tone: LedgerRow["checkTone"]): string {
  if (tone === "alert") return "bg-[#FEE2E2] text-[#991B1B] border-[#B91C1C]/30";
  if (tone === "warn") return "bg-[#FEF3C7] text-[#92400E] border-[#B45309]/30";
  return "bg-[#E6F4F0] text-[#0B5D48] border-[#0E7A5F]/25";
}

function checkIcon(tone: LedgerRow["checkTone"]): string {
  if (tone === "alert") return "✕";
  if (tone === "warn") return "▲";
  return "✓";
}

export const MonitorsView: React.FC<MonitorsViewProps> = ({
  focusLab = false,
  onInspectProof,
}) => {
  const { t } = useI18n();
  const [snapshot, setSnapshot] = useState<LedgerSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [filter, setFilter] = useState<LedgerFilter>("all");
  const [query, setQuery] = useState("");
  const [selectedRef, setSelectedRef] = useState<string | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState<boolean>(focusLab);
  const [scaleOpen, setScaleOpen] = useState(false);
  const [detailsOpenId, setDetailsOpenId] = useState<string | null>(null);
  const advancedRef = useRef<HTMLDivElement>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    const next = await fetchAuditLedger();
    setSnapshot(next);
    setLoading(false);
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (focusLab) {
      setAdvancedOpen(true);
      advancedRef.current?.scrollIntoView?.({ behavior: "smooth", block: "start" });
    }
  }, [focusLab]);

  const anyUnavailable =
    snapshot !== null && (!snapshot.rmReachable || !snapshot.lmReachable);

  const filteredRows = useMemo(() => {
    if (!snapshot) return [];
    const q = query.trim().toLowerCase();
    return snapshot.rows.filter((row) => {
      if (filter === "attention" && !row.needsAttention) return false;
      if (
        (filter === "revenue" || filter === "rti" || filter === "land") &&
        row.department !== filter
      ) {
        return false;
      }
      if (!q) return true;
      return (
        row.shortTitle.toLowerCase().includes(q) ||
        row.recordRef.toLowerCase().includes(q) ||
        row.departmentLabel.toLowerCase().includes(q) ||
        row.statusLabel.toLowerCase().includes(q) ||
        row.checkLabel.toLowerCase().includes(q)
      );
    });
  }, [snapshot, filter, query]);

  const selectedRow = useMemo(
    () => snapshot?.rows.find((r) => r.recordRef === selectedRef) ?? null,
    [snapshot, selectedRef]
  );

  // Unmatched alerts (e.g., global log-level alerts like split_view_detected)
  const unmatchedAlerts: LedgerAlert[] = useMemo(() => {
    if (!snapshot) return [];
    const matchedKeys = new Set<string>();
    for (const r of snapshot.rows) {
      for (const a of r.alerts) {
        matchedKeys.add(`${a.alert_code}:${a.record_ref ?? ""}:${a.event_id ?? ""}`);
      }
    }
    return [...snapshot.rmAlerts, ...snapshot.lmAlerts].filter(
      (a) => !matchedKeys.has(`${a.alert_code}:${a.record_ref ?? ""}:${a.event_id ?? ""}`)
    );
  }, [snapshot]);

  const witnessCards = [1, 2, 3].map((num) => {
    const agreed = snapshot !== null && snapshot.witnessesAgreed >= num;
    return {
      num,
      label: `Witness ${num}`,
      status: !snapshot
        ? "Checking…"
        : agreed
          ? snapshot.latestTreeSize > 0
            ? `Agrees on log #${snapshot.latestTreeSize}`
            : "Agrees"
          : "Not reached",
      agreed,
    };
  });

  const deptCounts = {
    all: snapshot?.totalRecords ?? 0,
    attention: snapshot?.attentionCount ?? 0,
    revenue: snapshot?.rows.filter((r) => r.department === "revenue").length ?? 0,
    rti: snapshot?.rows.filter((r) => r.department === "rti").length ?? 0,
    land: snapshot?.rows.filter((r) => r.department === "land").length ?? 0,
  };

  return (
    <div className="w-full">
      {/* Compact Civic Navy Header */}
      <section className="btl-hero-surface border-b-2 border-[#0A1D30]">
        <div aria-hidden="true" className="btl-hero-grid pointer-events-none absolute inset-0" />
        <div className="relative mx-auto flex max-w-6xl flex-wrap items-end justify-between gap-4 px-4 py-9 md:py-11">
          <div>
            <h1 className="text-[28px] font-bold tracking-[-0.025em] text-white md:text-[34px]">
              {t.auditTitle}
            </h1>
            <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-slate-200 md:text-base">
              Every record committed to the public log — click any row to compare the live
              department database side-by-side against the locked copy.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void refresh()}
            disabled={loading}
            className="focus-ring btl-btn-tactile inline-flex h-10 items-center gap-2 rounded-lg bg-white px-4 text-xs font-bold text-[#0F2942] shadow-sm hover:bg-[#EEF3F9] disabled:opacity-60"
          >
            {loading ? t.auditRefreshingBtn : "Refresh Log"}
          </button>
        </div>
      </section>

      <div className="mx-auto max-w-6xl space-y-5 px-4 py-7 md:py-9">
        {/* Band 1: Plain-English Summary Strip (fail-closed if monitors unreachable) */}
        <section
          data-testid="ledger-summary-strip"
          aria-label="Audit Ledger summary"
          className="grid gap-3 md:grid-cols-3"
        >
          <div className="btl-bento bg-white p-4">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[#4A6178]">
              Records in Log
            </div>
            <div className="mt-1 text-xl font-bold text-[#0F2942] tabular-nums">
              {!snapshot ? "—" : `${snapshot.totalRecords} records checked`}
            </div>
          </div>

          <div
            className={`btl-bento p-4 ${
              anyUnavailable
                ? "border-[#B91C1C]/40 bg-[#FEE2E2] text-[#991B1B]"
                : snapshot && snapshot.attentionCount > 0
                  ? "border-[#B45309]/40 bg-[#FEF3C7] text-[#92400E]"
                  : "border-[#0E7A5F]/35 bg-[#E6F4F0] text-[#0B5D48]"
            }`}
          >
            <div className="text-[11px] font-semibold uppercase tracking-wider opacity-80">
              Integrity Status
            </div>
            <div className="mt-1 text-xl font-bold tabular-nums">
              {!snapshot
                ? "—"
                : anyUnavailable
                  ? t.monitorUnavailableBadge
                  : snapshot.attentionCount > 0
                    ? `${snapshot.attentionCount} needs attention`
                    : "All records match"}
            </div>
          </div>

          <div className="btl-bento bg-white p-4">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[#4A6178]">
              Witness Agreement
            </div>
            <div className="mt-1 text-xl font-bold text-[#0F2942] tabular-nums">
              {!snapshot
                ? "—"
                : `${snapshot.witnessesAgreed} of 3 witnesses agree`}
            </div>
          </div>
        </section>

        {/* Fail-closed alert if either monitor is unreachable */}
        {anyUnavailable && (
          <div
            role="alert"
            className="rounded-xl border-2 border-[#B91C1C]/35 bg-[#FEE2E2] px-4 py-3 text-xs font-medium text-[#991B1B]"
          >
            <strong>{t.monitorUnavailableBadge}:</strong>{" "}
            {[snapshot?.rmError, snapshot?.lmError].filter(Boolean).join(" · ")}. We never show
            &ldquo;0 issues&rdquo; when an independent monitor cannot be reached.
          </div>
        )}

        {/* Band 2: Clean 3-Witness Agreement Strip */}
        <section
          data-testid="witness-agreement-strip"
          aria-label="Independent witness agreement"
          className="grid gap-3 sm:grid-cols-3"
        >
          {witnessCards.map((w) => (
            <div
              key={w.num}
              className={`flex items-center gap-3 rounded-xl border px-4 py-3 text-xs ${
                w.agreed
                  ? "border-[#0E7A5F]/25 bg-white text-[#0F2942]"
                  : "border-[#D6E0EB] bg-[#F7F9FC] text-[#4A6178]"
              }`}
            >
              <span
                aria-hidden="true"
                className={`inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full font-bold ${
                  w.agreed
                    ? "bg-[#E6F4F0] text-[#0E7A5F]"
                    : "bg-[#E2E8F0] text-[#4A6178]"
                }`}
              >
                {w.agreed ? "✓" : "○"}
              </span>
              <div className="min-w-0">
                <div className="font-bold">{w.label}</div>
                <div className="truncate text-[11px] text-[#4A6178]">{w.status}</div>
              </div>
            </div>
          ))}
        </section>

        {/* Side-by-Side Inspector Panel (opens in place when a row is clicked) */}
        {selectedRow && (
          <RecordInspectorDrawer
            row={selectedRow}
            witnessesAgreed={snapshot?.witnessesAgreed ?? 0}
            onClose={() => setSelectedRef(null)}
            onInspectProof={onInspectProof}
          />
        )}

        {/* Band 3 & 4: Filter Bar + Clean 6-Column Public Ledger Table */}
        <section className="btl-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#D6E0EB] bg-[#F7F9FC] px-4 py-3.5 sm:px-5">
            <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter ledger records">
              {(
                [
                  { id: "all", label: `All (${deptCounts.all})` },
                  { id: "attention", label: `Needs Attention (${deptCounts.attention})` },
                  { id: "revenue", label: `Revenue (${deptCounts.revenue})` },
                  { id: "rti", label: `RTI (${deptCounts.rti})` },
                  { id: "land", label: `Land (${deptCounts.land})` },
                ] as { id: LedgerFilter; label: string }[]
              ).map((item) => {
                const active = filter === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setFilter(item.id)}
                    className={`focus-ring rounded-full border px-3 py-1 text-xs font-semibold transition-colors ${
                      active
                        ? "border-[#0F2942] bg-[#0F2942] text-white"
                        : "border-[#CBD5E1] bg-white text-[#334E68] hover:border-[#0F2942]"
                    }`}
                  >
                    {item.label}
                  </button>
                );
              })}
            </div>

            <div className="w-full sm:w-64">
              <label htmlFor="ledger-search-input" className="sr-only">
                Search records
              </label>
              <input
                id="ledger-search-input"
                name="ledger_search"
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search record or reference…"
                className="focus-ring w-full rounded-lg border border-[#B6C6D8] bg-white px-3 py-1.5 text-xs text-[#0F2942]"
              />
            </div>
          </div>

          {/* Desktop 6-Column Table */}
          <div className="hidden overflow-x-auto md:block">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#D6E0EB] bg-white text-[11px] font-bold uppercase tracking-wider text-[#4A6178]">
                  <th className="px-5 py-3">Record</th>
                  <th className="px-4 py-3">Department</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Last Logged</th>
                  <th className="px-4 py-3">Check Result</th>
                  <th className="px-5 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2E8F0]">
                {loading && !snapshot && (
                  <tr>
                    <td colSpan={6} className="px-5 py-8 text-center text-[#4A6178]">
                      Loading public log entries…
                    </td>
                  </tr>
                )}
                {!loading && filteredRows.length === 0 && (
                  <tr>
                    <td colSpan={6} className="px-5 py-8 text-center text-[#4A6178]">
                      No matching records found in the log.
                    </td>
                  </tr>
                )}
                {filteredRows.map((row) => {
                  const isSelected = selectedRef === row.recordRef;
                  return (
                    <tr
                      key={row.recordRef}
                      className={`transition-colors ${
                        isSelected ? "bg-[#EEF3F9]" : "hover:bg-[#F7F9FC]"
                      }`}
                    >
                      <td className="px-5 py-3.5">
                        <div className="font-bold text-[#0F2942]">{row.shortTitle}</div>
                        <div className="mt-0.5 font-mono text-[11px] text-[#4A6178]">
                          {row.recordRef}
                        </div>
                      </td>
                      <td className="px-4 py-3.5 font-medium text-[#334E68]">
                        {row.departmentLabel}
                      </td>
                      <td className="px-4 py-3.5 text-[#0F2942]">{row.statusLabel}</td>
                      <td className="px-4 py-3.5 text-[#4A6178] tabular-nums">
                        {row.lastLoggedDate}
                        {row.elapsedDays !== null && (
                          <div className="text-[10px] font-semibold text-[#92400E]">
                            {row.elapsedDays} days elapsed
                          </div>
                        )}
                      </td>
                      <td className="px-4 py-3.5">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${checkPillClass(row.checkTone)}`}
                        >
                          <span aria-hidden="true">{checkIcon(row.checkTone)}</span>
                          <span>{row.checkLabel}</span>
                        </span>
                      </td>
                      <td className="px-5 py-3.5 text-right">
                        <button
                          type="button"
                          onClick={() => setSelectedRef(row.recordRef)}
                          className="focus-ring rounded-lg border border-[#B6C6D8] bg-white px-3 py-1.5 text-xs font-semibold text-[#0F2942] hover:border-[#0F2942] hover:bg-[#EEF3F9]"
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Mobile Stacked Card Layout (zero horizontal overflow at 390×844) */}
          <div className="divide-y divide-[#E2E8F0] md:hidden">
            {filteredRows.length === 0 && !loading && (
              <p className="px-4 py-6 text-center text-xs text-[#4A6178]">
                No matching records found in the log.
              </p>
            )}
            {filteredRows.map((row) => (
              <div key={row.recordRef} className="space-y-2 p-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-sm font-bold text-[#0F2942]">{row.shortTitle}</div>
                    <div className="truncate font-mono text-[11px] text-[#4A6178]">
                      {row.recordRef}
                    </div>
                  </div>
                  <span
                    className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-semibold ${checkPillClass(row.checkTone)}`}
                  >
                    <span aria-hidden="true">{checkIcon(row.checkTone)}</span>
                    <span>{row.checkLabel}</span>
                  </span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-[#334E68]">
                  <span>
                    {row.departmentLabel} · {row.statusLabel} · {row.lastLoggedDate}
                  </span>
                  <button
                    type="button"
                    onClick={() => setSelectedRef(row.recordRef)}
                    className="focus-ring rounded-lg border border-[#B6C6D8] bg-white px-3 py-1 text-xs font-semibold text-[#0F2942]"
                  >
                    Inspect
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Global Log-Level Alerts (only shown when present, e.g., split-view fork) */}
        {unmatchedAlerts.length > 0 && (
          <section className="btl-card border-t-4 border-t-[#B91C1C] p-5">
            <h2 className="text-sm font-bold text-[#991B1B]">
              Additional Oversight Alerts ({unmatchedAlerts.length})
            </h2>
            <ul className="mt-3 space-y-2 text-xs">
              {unmatchedAlerts.map((a, idx) => {
                const key = `${a.alert_id ?? a.alert_code}-${a.record_ref ?? ""}-${idx}`;
                const expanded = detailsOpenId === key;
                return (
                  <li
                    key={key}
                    className="rounded-xl border border-[#B91C1C]/30 bg-[#FEE2E2]/45 px-4 py-3 text-[#7F1D1D]"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-bold">
                        {t.alertLabels[a.alert_code] ?? a.alert_code.replaceAll("_", " ")}
                      </span>
                      <button
                        type="button"
                        aria-expanded={expanded}
                        onClick={() => setDetailsOpenId(expanded ? null : key)}
                        className="focus-ring text-[11px] font-semibold underline"
                      >
                        {expanded ? "Hide Details" : "Technical Details"}
                      </button>
                    </div>
                    <p className="mt-1">{a.mismatch_summary ?? a.summary}</p>
                    {expanded && (
                      <pre className="mt-2 overflow-auto rounded bg-white p-2 font-mono text-[10px] text-[#0F2942]">
                        {JSON.stringify(a, null, 2)}
                      </pre>
                    )}
                  </li>
                );
              })}
            </ul>
          </section>
        )}

        {/* Quiet Collapsed Advanced Security Checks Drawer (no drill button wall on load!) */}
        <div ref={advancedRef} className="btl-card overflow-hidden">
          <button
            type="button"
            aria-expanded={advancedOpen}
            onClick={() => setAdvancedOpen((p) => !p)}
            className="focus-ring flex w-full items-center justify-between px-5 py-3.5 text-left hover:bg-[#F7F9FC]"
          >
            <div>
              <div className="text-sm font-bold text-[#0F2942]">
                Advanced Security Checks
              </div>
              <div className="text-xs text-[#4A6178]">
                Test forged 1-key signatures, duplicate land parcels, split-view log forks, and
                cancelled signing keys.
              </div>
            </div>
            <span className="shrink-0 font-mono text-xs text-[#4A6178]">
              {advancedOpen ? t.hideLabel : t.showLabel}
            </span>
          </button>
          {advancedOpen && (
            <div className="btl-menu-drop border-t border-[#D6E0EB] p-4">
              <InsiderAttackLab />
            </div>
          )}
        </div>

        {/* Quiet Collapsed Scale & National Pilot Benchmarks */}
        <div className="btl-card overflow-hidden">
          <button
            type="button"
            aria-expanded={scaleOpen}
            onClick={() => setScaleOpen((p) => !p)}
            className="focus-ring flex w-full items-center justify-between px-5 py-3.5 text-left hover:bg-[#F7F9FC]"
          >
            <div>
              <div className="text-sm font-bold text-[#0F2942]">
                Scale Benchmark &amp; Pilot Readiness (100,000 Records)
              </div>
              <div className="text-xs text-[#4A6178]">
                Verified e5 performance measurements, SQLite caveat, QR sizing truth, and DPDP
                timeline.
              </div>
            </div>
            <span className="shrink-0 font-mono text-xs text-[#4A6178]">
              {scaleOpen ? t.hideLabel : t.showLabel}
            </span>
          </button>
          {scaleOpen && (
            <div className="btl-menu-drop border-t border-[#D6E0EB] p-4">
              <MeasuredScaleCard />
            </div>
          )}
        </div>

        <p className="text-center text-[11px] text-[#4A6178]">
          Synthetic demo only — independence across departments, log, witnesses, and monitors is
          simulated on a single host (A02).
        </p>
      </div>
    </div>
  );
};

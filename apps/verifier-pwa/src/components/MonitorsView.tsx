import React, { useCallback, useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n/I18nContext";
import { InsiderAttackLab } from "./InsiderAttackLab";
import { MeasuredScaleCard } from "./MeasuredScaleCard";

interface MonitorAlert {
  alert_id?: string;
  alert_code: string;
  severity?: string;
  org_id?: string | null;
  record_ref?: string | null;
  event_id?: string | null;
  leaf_index?: number | null;
  checkpoint_size?: number | null;
  mismatch_summary?: string;
  summary?: string;
  evidence?: Record<string, unknown>;
  created_at_utc?: string;
  detected_at_utc?: string;
}

interface MonitorFeedState {
  reachable: boolean;
  status: string;
  alertCount: number;
  alerts: MonitorAlert[];
  error: string | null;
  disclaimer?: string | null;
}

interface MonitorsViewProps {
  focusLab?: boolean;
  onInspectProof?: (eventId: string | null, recordRef: string | null) => void;
}

function severityStyle(severity?: string, code = ""): string {
  const s = (severity ?? "").toUpperCase();
  const c = code.toLowerCase();
  if (
    s === "CRITICAL" ||
    (!s &&
      (c.includes("tampered") ||
        c.includes("deleted") ||
        c.includes("split_view") ||
        c.includes("receipt_timeout")))
  ) {
    return "bg-[#B91C1C] text-white";
  }
  if (s === "HIGH") return "bg-[#9A3412] text-white";
  if (s === "INFO") return "bg-[#334E68] text-white";
  return "bg-[#B45309] text-white";
}

function alertCardTone(severity?: string, code = ""): string {
  const s = (severity ?? "").toUpperCase();
  const c = code.toLowerCase();
  if (
    s === "CRITICAL" ||
    (!s &&
      (c.includes("tampered") ||
        c.includes("deleted") ||
        c.includes("split_view") ||
        c.includes("receipt_timeout")))
  ) {
    return "border-[#B91C1C]/35 bg-[#FEE2E2]/50 text-[#7F1D1D]";
  }
  return "border-[#B45309]/35 bg-[#FEF3C7]/55 text-[#78350F]";
}

async function fetchMonitor(basePath: string): Promise<MonitorFeedState> {
  try {
    const [statusRes, alertsRes] = await Promise.all([
      fetch(`${basePath}/monitor/v1/status`),
      fetch(`${basePath}/monitor/v1/alerts`),
    ]);
    if (!statusRes.ok || !alertsRes.ok) {
      return {
        reachable: false,
        status: "UNAVAILABLE",
        alertCount: 0,
        alerts: [],
        error: `HTTP ${statusRes.status}/${alertsRes.status}`,
      };
    }
    const statusJson = (await statusRes.json()) as {
      state?: string;
      status?: string;
      disclaimer?: string;
    };
    const alertsJson = (await alertsRes.json()) as {
      count?: number;
      alerts?: MonitorAlert[];
    };
    const alerts = Array.isArray(alertsJson.alerts) ? alertsJson.alerts : [];
    return {
      reachable: true,
      status: statusJson.state ?? statusJson.status ?? (alerts.length > 0 ? "ALERTS" : "OK"),
      alertCount: alertsJson.count ?? alerts.length,
      alerts,
      error: null,
      disclaimer: statusJson.disclaimer ?? null,
    };
  } catch {
    return {
      reachable: false,
      status: "UNAVAILABLE",
      alertCount: 0,
      alerts: [],
      error: "Monitor unreachable.",
    };
  }
}

const AlertRow: React.FC<{
  alert: MonitorAlert;
  humanLabel: string;
  onInspectProof?: ((eventId: string | null, recordRef: string | null) => void) | undefined;
}> = ({ alert, humanLabel, onInspectProof }) => {
  const [detailsOpen, setDetailsOpen] = useState(false);
  const message = alert.mismatch_summary ?? alert.summary ?? "";
  const timestamp = alert.created_at_utc ?? alert.detected_at_utc;
  const elapsedDays =
    typeof alert.evidence?.elapsed_days === "number" ? alert.evidence.elapsed_days : null;
  const resolvedSeverity = alert.severity ?? "MEDIUM";

  return (
    <li
      className={`btl-reveal rounded-xl border px-4 py-3 text-xs ${alertCardTone(resolvedSeverity, alert.alert_code)}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex rounded px-2 py-0.5 text-[10px] font-bold tracking-wider ${severityStyle(resolvedSeverity, alert.alert_code)}`}
          >
            {resolvedSeverity.toUpperCase()}
          </span>
          <span className="inline-flex rounded-full border border-current/20 bg-white/80 px-2.5 py-0.5 text-[11px] font-bold text-[#0F2942]">
            {humanLabel}
          </span>
        </div>
        {timestamp && <span className="font-mono text-[11px] text-[#4A6178]">{timestamp}</span>}
      </div>

      {message && <p className="mt-2 leading-relaxed text-[#0F2942]">{message}</p>}

      {elapsedDays !== null && (
        <p className="mt-1.5 inline-flex items-center rounded-md bg-white/75 px-2 py-0.5 text-[11px] font-semibold text-[#92400E]">
          {elapsedDays} days elapsed — 30-day statutory reference
        </p>
      )}

      <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-current/15 pt-2">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-[#334E68]">
          {alert.leaf_index !== null && alert.leaf_index !== undefined && (
            <span>leaf #{alert.leaf_index}</span>
          )}
          {alert.event_id && <span>{alert.event_id}</span>}
          {!alert.event_id && alert.record_ref && <span>{alert.record_ref}</span>}
        </div>
        <div className="flex items-center gap-2">
          {(alert.event_id || alert.record_ref) && onInspectProof && (
            <button
              type="button"
              onClick={() => onInspectProof(alert.event_id ?? null, alert.record_ref ?? null)}
              className="focus-ring rounded-md border border-[#0F2942]/30 bg-white px-2.5 py-1 text-[11px] font-semibold text-[#0F2942] hover:bg-[#0F2942] hover:text-white"
            >
              Inspect Proof →
            </button>
          )}
          <button
            type="button"
            aria-expanded={detailsOpen}
            onClick={() => setDetailsOpen((prev) => !prev)}
            className="focus-ring rounded-md px-2 py-1 text-[11px] font-semibold text-[#334E68] hover:bg-white/70 hover:text-[#0F2942]"
          >
            {detailsOpen ? "Hide Technical Details ▲" : "Technical Details ▼"}
          </button>
        </div>
      </div>

      {detailsOpen && (
        <div className="btl-menu-drop mt-2 space-y-1.5 rounded-lg border border-[#D6E0EB] bg-white p-2.5 text-[11px] text-[#0F2942]">
          <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono">
            <span>
              <strong>code:</strong> {alert.alert_code}
            </span>
            {alert.org_id && (
              <span>
                <strong>org:</strong> {alert.org_id}
              </span>
            )}
            {alert.record_ref && (
              <span>
                <strong>ref:</strong> {alert.record_ref}
              </span>
            )}
          </div>
          {alert.evidence && (
            <pre className="max-h-36 overflow-auto rounded bg-[#F7F9FC] p-2 font-mono text-[10px]">
              {JSON.stringify(alert.evidence, null, 2)}
            </pre>
          )}
        </div>
      )}
    </li>
  );
};

const MonitorPanel: React.FC<{
  title: string;
  subtitle: string;
  technicalInfo: string;
  accentClass: string;
  state: MonitorFeedState | null;
  onInspectProof?: ((eventId: string | null, recordRef: string | null) => void) | undefined;
}> = ({ title, subtitle, technicalInfo, accentClass, state, onInspectProof }) => {
  const { t } = useI18n();
  const [techOpen, setTechOpen] = useState(false);

  const statusTone = !state
    ? "bg-[#EEF3F9] text-[#4A6178]"
    : !state.reachable || state.status === "UNAVAILABLE" || state.status === "DEGRADED"
      ? "bg-[#FEE2E2] text-[#991B1B]"
      : state.alertCount > 0 || state.status === "ALERTS"
        ? "bg-[#FEF3C7] text-[#92400E]"
        : "bg-[#E6F4F0] text-[#0B5D48]";

  const statusLabel = !state
    ? t.monitorNotLoaded
    : !state.reachable
      ? t.monitorUnavailableBadge
      : state.alertCount > 0 || state.status === "ALERTS"
        ? t.monitorAlertsBadge(state.alertCount)
        : t.monitorHealthyBadge;

  const humanAlertLabel = (code: string) => t.alertLabels[code] ?? code.replaceAll("_", " ");

  return (
    <section className={`btl-card flex flex-col border-t-4 ${accentClass} p-6`}>
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[#D6E0EB] pb-4">
        <div>
          <h2 className="text-base font-bold text-[#0F2942]">{title}</h2>
          <p className="mt-1 text-xs leading-relaxed text-[#4A6178]">{subtitle}</p>
        </div>
        <span className={`inline-flex shrink-0 rounded-full px-3 py-1 text-xs font-bold ${statusTone}`}>
          {statusLabel}
        </span>
      </div>

      <div className="flex-1 pt-4">
        {!state && <p className="text-xs text-[#4A6178]">{t.monitorNotLoadedHint}</p>}

        {state && !state.reachable && (
          <div
            role="alert"
            className="rounded-xl border-2 border-[#B91C1C]/35 bg-[#FEE2E2] px-4 py-3 text-xs font-medium text-[#991B1B]"
          >
            <strong>{t.monitorUnavailableBadge}:</strong> {state.error}
          </div>
        )}

        {state && state.reachable && state.alerts.length === 0 && (
          <p className="rounded-xl border border-[#0E7A5F]/25 bg-[#E6F4F0]/60 px-4 py-3 text-xs leading-relaxed text-[#0B5D48]">
            {t.monitorHealthyNote}
          </p>
        )}

        {state && state.reachable && state.alerts.length > 0 && (
          <ul className="space-y-3">
            {state.alerts.map((a, idx) => (
              <AlertRow
                key={a.alert_id ?? `${a.alert_code}-${idx}`}
                alert={a}
                humanLabel={humanAlertLabel(a.alert_code)}
                onInspectProof={onInspectProof}
              />
            ))}
          </ul>
        )}
      </div>

      {/* Expandable Technical Info (no internal port numbers) */}
      <div className="mt-4 border-t border-[#D6E0EB] pt-3">
        <button
          type="button"
          aria-expanded={techOpen}
          onClick={() => setTechOpen((prev) => !prev)}
          className="focus-ring flex w-full items-center justify-between text-left text-[11px] font-medium text-[#4A6178] hover:text-[#0F2942]"
        >
          <span>{t.technicalInfo}</span>
          <span className="font-mono">{techOpen ? t.hideLabel : t.showLabel}</span>
        </button>
        {techOpen && (
          <p className="btl-menu-drop mt-2 rounded-lg bg-[#F7F9FC] px-3 py-2 font-mono text-[11px] text-[#334E68]">
            {technicalInfo}
          </p>
        )}
      </div>
    </section>
  );
};

export const MonitorsView: React.FC<MonitorsViewProps> = ({ focusLab = false, onInspectProof }) => {
  const { t } = useI18n();
  const [rmState, setRmState] = useState<MonitorFeedState | null>(null);
  const [lmState, setLmState] = useState<MonitorFeedState | null>(null);
  const [loading, setLoading] = useState(false);
  const labRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (focusLab && labRef.current && typeof labRef.current.scrollIntoView === "function") {
      labRef.current.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, [focusLab]);

  const refresh = useCallback(async () => {
    setLoading(true);
    const [rm, lm] = await Promise.all([fetchMonitor("/api/rm"), fetchMonitor("/api/lm")]);
    setRmState(rm);
    setLmState(lm);
    setLoading(false);
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const onlineCount = [rmState, lmState].filter((s) => s?.reachable).length;
  const anyUnreachable =
    (rmState !== null && !rmState.reachable) || (lmState !== null && !lmState.reachable);
  const totalAlerts =
    (rmState?.reachable ? rmState.alertCount : 0) +
    (lmState?.reachable ? lmState.alertCount : 0);

  const overallTone = !rmState && !lmState
    ? "border-[#D6E0EB] bg-white text-[#0F2942]"
    : anyUnreachable
      ? "border-[#B91C1C]/40 bg-[#FEE2E2] text-[#991B1B]"
      : totalAlerts > 0
        ? "border-[#B45309]/40 bg-[#FEF3C7] text-[#92400E]"
        : "border-[#0E7A5F]/40 bg-[#E6F4F0] text-[#0B5D48]";

  const overallLabel = !rmState && !lmState
    ? t.monitorNotLoaded
    : anyUnreachable
      ? t.monitorUnavailableBadge
      : totalAlerts > 0
        ? t.auditStatusAttention
        : t.auditStatusHealthy;

  return (
    <div className="w-full">
      {/* Compact Civic Navy Header Banner */}
      <section className="btl-hero-surface border-b-2 border-[#0A1D30]">
        <div aria-hidden="true" className="btl-hero-grid pointer-events-none absolute inset-0" />
        <div className="relative mx-auto flex max-w-6xl flex-wrap items-end justify-between gap-4 px-4 py-10 md:py-12">
          <div>
            <h1 className="text-[28px] font-bold tracking-[-0.025em] text-white md:text-[36px]">
              {t.auditTitle}
            </h1>
            <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-200 md:text-base">
              {t.auditSubtitle}{" "}
              <strong className="text-amber-200">{t.auditSubtitleUnavailable}</strong>.
            </p>
          </div>

          <button
            type="button"
            onClick={() => void refresh()}
            disabled={loading}
            className="focus-ring btl-btn-tactile inline-flex h-10 items-center gap-2 rounded-lg bg-white px-4 text-xs font-bold text-[#0F2942] shadow-sm hover:bg-[#EEF3F9] disabled:opacity-60"
          >
            {loading ? t.auditRefreshingBtn : t.auditRefreshBtn}
          </button>
        </div>
      </section>

      <div className="mx-auto max-w-6xl space-y-6 px-4 py-8 md:py-10">
        {/* 3-Tile Bento Oversight Health Summary — Unified Sans-Serif Typography + tabular-nums */}
        <div className="grid gap-4 md:grid-cols-3">
          <div className={`btl-bento p-5 ${overallTone}`}>
            <div className="text-xs font-semibold uppercase tracking-wider opacity-80">
              {t.auditSummaryStatus}
            </div>
            <div className="mt-2 text-xl font-bold leading-snug tracking-tight">
              {overallLabel}
            </div>
          </div>

          <div className="btl-bento bg-white p-5">
            <div className="text-xs font-semibold uppercase tracking-wider text-[#4A6178]">
              {t.auditSummaryAlerts}
            </div>
            <div className="mt-2 text-2xl font-bold tracking-tight text-[#0F2942] tabular-nums">
              {!rmState && !lmState ? "—" : anyUnreachable ? `${totalAlerts}+` : totalAlerts}
            </div>
          </div>

          <div className="btl-bento bg-white p-5">
            <div className="text-xs font-semibold uppercase tracking-wider text-[#4A6178]">
              {t.auditSummaryOnline}
            </div>
            <div className="mt-2 text-2xl font-bold tracking-tight text-[#0F2942] tabular-nums">
              {!rmState && !lmState ? "—" : t.auditOnlineCountFmt(onlineCount)}
            </div>
          </div>
        </div>

        {/* Two Monitor Panels */}
        <div className="grid gap-5 lg:grid-cols-2">
          <MonitorPanel
            title={t.rmTitle}
            subtitle={t.rmSub}
            technicalInfo="COMP-09 · Same-origin read-only proxy /api/rm (isolated oversight zone)"
            accentClass="border-t-[#B45309]"
            state={rmState}
            onInspectProof={onInspectProof}
          />
          <MonitorPanel
            title={t.lmTitle}
            subtitle={t.lmSub}
            technicalInfo="COMP-10 · Same-origin read-only proxy /api/lm (isolated oversight zone)"
            accentClass="border-t-[#0F2942]"
            state={lmState}
            onInspectProof={onInspectProof}
          />
        </div>

        {/* Sandboxed Insider Attack Lab */}
        <div ref={labRef}>
          <InsiderAttackLab />
        </div>

        {/* Measured Scale & National Pilot Readiness (exact e5 benchmarks) */}
        <MeasuredScaleCard />

        {/* Plain-language legend */}
        <section className="btl-card p-5">
          <h2 className="mb-3 text-xs font-bold uppercase tracking-wider text-[#4A6178]">
            {t.whatMonitorsWatchFor}
          </h2>
          <div className="flex flex-wrap gap-2 text-xs">
            {Object.entries(t.alertLabels).map(([code, label]) => (
              <span
                key={code}
                title={code}
                className="rounded-full border border-[#D6E0EB] bg-[#F7F9FC] px-3 py-1 font-medium text-[#334E68]"
              >
                {label}
              </span>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
};

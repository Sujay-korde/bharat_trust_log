import React, { useCallback, useEffect, useState } from "react";
import { useI18n } from "../i18n/I18nContext";

interface MonitorAlert {
  alert_id?: string;
  alert_code: string;
  severity?: string;
  org_id?: string | null;
  record_ref?: string | null;
  event_id?: string | null;
  summary?: string;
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

function alertTone(code: string): string {
  const c = code.toLowerCase();
  if (
    c.includes("tampered") ||
    c.includes("deleted") ||
    c.includes("split_view") ||
    c.includes("receipt_timeout")
  ) {
    return "border-[#B91C1C]/35 bg-[#FEE2E2]/65 text-[#991B1B]";
  }
  return "border-[#B45309]/35 bg-[#FEF3C7]/65 text-[#92400E]";
}

function alertPillTone(code: string): string {
  const c = code.toLowerCase();
  if (
    c.includes("tampered") ||
    c.includes("deleted") ||
    c.includes("split_view") ||
    c.includes("receipt_timeout")
  ) {
    return "bg-[#B91C1C] text-white";
  }
  return "bg-[#B45309] text-white";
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

const MonitorPanel: React.FC<{
  title: string;
  subtitle: string;
  technicalInfo: string;
  accentClass: string;
  state: MonitorFeedState | null;
}> = ({ title, subtitle, technicalInfo, accentClass, state }) => {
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

  const humanAlertLabel = (code: string) =>
    t.alertLabels[code] ?? code.replaceAll("_", " ");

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
          <ul className="space-y-2.5">
            {state.alerts.map((a, idx) => (
              <li
                key={a.alert_id ?? `${a.alert_code}-${idx}`}
                className={`btl-reveal rounded-xl border px-4 py-3 text-xs ${alertTone(a.alert_code)}`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`inline-flex rounded-full px-2.5 py-0.5 text-[11px] font-bold ${alertPillTone(a.alert_code)}`}
                    >
                      {humanAlertLabel(a.alert_code)}
                    </span>
                    <span className="font-mono text-[11px] text-[#4A6178]">{a.alert_code}</span>
                  </div>
                  {a.detected_at_utc && (
                    <span className="font-mono text-[11px] text-[#4A6178]">
                      {a.detected_at_utc}
                    </span>
                  )}
                </div>
                {a.summary && <p className="mt-1.5 text-[#0F2942]">{a.summary}</p>}
                {(a.org_id || a.record_ref) && (
                  <p className="mt-1 font-mono text-[11px] text-[#4A6178]">
                    {a.org_id ? `org=${a.org_id} ` : ""}
                    {a.record_ref ? `ref=${a.record_ref}` : ""}
                  </p>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>

      {/* Expandable Technical Info */}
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

export const MonitorsView: React.FC = () => {
  const { t } = useI18n();
  const [rmState, setRmState] = useState<MonitorFeedState | null>(null);
  const [lmState, setLmState] = useState<MonitorFeedState | null>(null);
  const [loading, setLoading] = useState(false);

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
        {/* 3-Tile Bento Oversight Health Summary */}
        <div className="grid gap-4 md:grid-cols-3">
          <div className={`btl-bento p-5 ${overallTone}`}>
            <div className="text-xs font-semibold uppercase tracking-wider opacity-80">
              {t.auditSummaryStatus}
            </div>
            <div className="mt-2 text-lg font-bold">{overallLabel}</div>
          </div>

          <div className="btl-bento bg-white p-5">
            <div className="text-xs font-semibold uppercase tracking-wider text-[#4A6178]">
              {t.auditSummaryAlerts}
            </div>
            <div className="mt-2 font-mono text-2xl font-bold text-[#0F2942]">
              {!rmState && !lmState ? "—" : anyUnreachable ? `${totalAlerts}+` : totalAlerts}
            </div>
          </div>

          <div className="btl-bento bg-white p-5">
            <div className="text-xs font-semibold uppercase tracking-wider text-[#4A6178]">
              {t.auditSummaryOnline}
            </div>
            <div className="mt-2 flex items-center gap-2">
              <span className="font-mono text-2xl font-bold text-[#0F2942]">
                {!rmState && !lmState ? "—" : t.auditOnlineCountFmt(onlineCount)}
              </span>
            </div>
          </div>
        </div>

        {/* Two Monitor Panels */}
        <div className="grid gap-5 lg:grid-cols-2">
          <MonitorPanel
            title={t.rmTitle}
            subtitle={t.rmSub}
            technicalInfo="COMP-09 · Proxy /api/rm → local port 8301 (TB-3 read-only zone)"
            accentClass="border-t-[#B45309]"
            state={rmState}
          />
          <MonitorPanel
            title={t.lmTitle}
            subtitle={t.lmSub}
            technicalInfo="COMP-10 · Proxy /api/lm → local port 8302 (TB-3 read-only zone)"
            accentClass="border-t-[#0F2942]"
            state={lmState}
          />
        </div>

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

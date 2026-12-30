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
    return "border-[#B91C1C]/30 bg-[#FEE2E2]/55 text-[#991B1B]";
  }
  return "border-[#B45309]/30 bg-[#FEF3C7]/55 text-[#92400E]";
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
  state: MonitorFeedState | null;
}> = ({ title, subtitle, technicalInfo, state }) => {
  const { t } = useI18n();
  const [techOpen, setTechOpen] = useState(false);

  const statusTone = !state
    ? "bg-[#F1F5F9] text-[#4A6178]"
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
    <section className="btl-card flex flex-col p-6">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[#E2E8F0] pb-4">
        <div>
          <h2 className="text-base font-semibold text-[#0F2942]">{title}</h2>
          <p className="mt-1 text-xs leading-relaxed text-[#4A6178]">{subtitle}</p>
        </div>
        <span className={`inline-flex shrink-0 rounded-full px-3 py-1 text-xs font-semibold ${statusTone}`}>
          {statusLabel}
        </span>
      </div>

      <div className="flex-1 pt-4">
        {!state && <p className="text-xs text-[#4A6178]">{t.monitorNotLoadedHint}</p>}

        {state && !state.reachable && (
          <div
            role="alert"
            className="rounded-xl border border-[#B91C1C]/35 bg-[#FEE2E2] px-4 py-3 text-xs font-medium text-[#991B1B]"
          >
            <strong>{t.monitorUnavailableBadge}:</strong> {state.error}
          </div>
        )}

        {state && state.reachable && state.alerts.length === 0 && (
          <p className="rounded-xl border border-[#0E7A5F]/20 bg-[#E6F4F0]/55 px-4 py-3 text-xs leading-relaxed text-[#0B5D48]">
            {t.monitorHealthyNote}
          </p>
        )}

        {state && state.reachable && state.alerts.length > 0 && (
          <ul className="space-y-2.5">
            {state.alerts.map((a, idx) => (
              <li
                key={a.alert_id ?? `${a.alert_code}-${idx}`}
                className={`rounded-xl border px-4 py-3 text-xs ${alertTone(a.alert_code)}`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`inline-flex rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${alertPillTone(a.alert_code)}`}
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
      <div className="mt-4 border-t border-[#E2E8F0] pt-3">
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
          <p className="mt-2 rounded-lg bg-[#F7F9FC] px-3 py-2 font-mono text-[11px] text-[#334E68]">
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

  return (
    <div className="mx-auto max-w-6xl space-y-8 px-4 py-10 md:py-14">
      <section className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[26px] font-bold tracking-[-0.025em] text-[#0F2942] md:text-[34px]">
            {t.auditTitle}
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-[#4A6178] md:text-base">
            {t.auditSubtitle}{" "}
            <strong className="text-[#991B1B]">{t.auditSubtitleUnavailable}</strong>.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void refresh()}
          disabled={loading}
          className="focus-ring inline-flex h-10 items-center rounded-lg bg-[#0F2942] px-4 text-xs font-semibold text-white transition-colors hover:bg-[#163656] disabled:opacity-60"
        >
          {loading ? t.auditRefreshingBtn : t.auditRefreshBtn}
        </button>
      </section>

      <div className="grid gap-5 lg:grid-cols-2">
        <MonitorPanel
          title={t.rmTitle}
          subtitle={t.rmSub}
          technicalInfo="COMP-09 · Proxy /api/rm → local port 8301 (TB-3 read-only zone)"
          state={rmState}
        />
        <MonitorPanel
          title={t.lmTitle}
          subtitle={t.lmSub}
          technicalInfo="COMP-10 · Proxy /api/lm → local port 8302 (TB-3 read-only zone)"
          state={lmState}
        />
      </div>

      <section className="btl-card p-5">
        <h2 className="mb-3 text-xs font-semibold uppercase tracking-wider text-[#4A6178]">
          {t.whatMonitorsWatchFor}
        </h2>
        <div className="flex flex-wrap gap-2 text-xs">
          {Object.entries(t.alertLabels).map(([code, label]) => (
            <span
              key={code}
              title={code}
              className="rounded-full border border-[#E2E8F0] bg-[#F7F9FC] px-3 py-1 font-medium text-[#334E68]"
            >
              {label}
            </span>
          ))}
        </div>
      </section>
    </div>
  );
};

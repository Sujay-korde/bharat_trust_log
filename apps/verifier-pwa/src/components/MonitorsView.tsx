import React, { useCallback, useEffect, useState } from "react";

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

const KNOWN_ALERT_BADGES = [
  "tampered",
  "deleted",
  "unlogged",
  "backdated",
  "wrong_hmac_tag",
  "RTI_overdue_30d",
  "RTI_responded_late",
  "split_view_detected",
  "receipt_timeout_60s",
] as const;

function alertTone(code: string): string {
  const c = code.toLowerCase();
  if (
    c.includes("tampered") ||
    c.includes("deleted") ||
    c.includes("split_view") ||
    c.includes("receipt_timeout")
  ) {
    return "border-[#B91C1C]/40 bg-[#FEE2E2] text-[#991B1B]";
  }
  return "border-[#B45309]/40 bg-[#FEF3C7] text-[#92400E]";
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
        status: "DEGRADED",
        alertCount: 0,
        alerts: [],
        error: `Monitor returned HTTP ${statusRes.status}/${alertsRes.status}. Cannot confirm log health.`,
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
      status: "DEGRADED",
      alertCount: 0,
      alerts: [],
      error: "Monitor unreachable. Never assume log is clean while oversight is degraded.",
    };
  }
}

const MonitorPanel: React.FC<{
  title: string;
  subtitle: string;
  state: MonitorFeedState | null;
}> = ({ title, subtitle, state }) => {
  const statusTone = !state
    ? "border-[#E2E8F0] bg-[#F7F9FC] text-[#334E68]"
    : !state.reachable || state.status === "DEGRADED"
      ? "border-[#B91C1C]/40 bg-[#FEE2E2] text-[#991B1B]"
      : state.alertCount > 0 || state.status === "ALERTS"
        ? "border-[#B45309]/40 bg-[#FEF3C7] text-[#92400E]"
        : "border-[#0E7A5F]/40 bg-[#E6F4F0] text-[#0B5D48]";

  return (
    <section className="rounded-xl border border-[#E2E8F0] bg-white p-5 shadow-xs">
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[#E2E8F0] pb-3">
        <div>
          <h3 className="text-base font-semibold text-[#0F2942]">{title}</h3>
          <p className="text-xs text-[#334E68]">{subtitle}</p>
        </div>
        <span className={`inline-flex rounded-full border px-3 py-0.5 text-xs font-bold ${statusTone}`}>
          {!state ? "Not Loaded" : state.reachable ? state.status : "DEGRADED (Unreachable)"}
        </span>
      </div>

      {!state && (
        <p className="mt-3 text-xs text-[#334E68]">Click Refresh Monitors to poll live status.</p>
      )}

      {state && !state.reachable && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-[#B91C1C]/30 bg-[#FEE2E2] px-3 py-2 text-xs font-medium text-[#991B1B]"
        >
          <strong>DEGRADED:</strong> {state.error}
        </div>
      )}

      {state && state.reachable && state.alerts.length === 0 && (
        <p className="mt-3 rounded-lg border border-[#0E7A5F]/20 bg-[#E6F4F0]/50 px-3 py-2 text-xs text-[#0B5D48]">
          Monitor responded and reports 0 recorded alerts in its current window. (Single-host
          simulated independence A02 applies.)
        </p>
      )}

      {state && state.reachable && state.alerts.length > 0 && (
        <ul className="mt-3 space-y-2">
          {state.alerts.map((a, idx) => (
            <li
              key={a.alert_id ?? `${a.alert_code}-${idx}`}
              className={`rounded-lg border px-3 py-2 text-xs ${alertTone(a.alert_code)}`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono font-bold">{a.alert_code}</span>
                {a.detected_at_utc && (
                  <span className="font-mono text-[11px]">{a.detected_at_utc}</span>
                )}
              </div>
              {a.summary && <p className="mt-1">{a.summary}</p>}
              {(a.org_id || a.record_ref) && (
                <p className="mt-1 font-mono text-[11px] opacity-90">
                  {a.org_id ? `org=${a.org_id} ` : ""}
                  {a.record_ref ? `ref=${a.record_ref}` : ""}
                </p>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
};

export const MonitorsView: React.FC = () => {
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
    <div className="space-y-5">
      <section className="rounded-xl border border-[#E2E8F0] bg-white p-5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-[#0F2942]">
              Oversight &amp; Monitor Alerts (TB-3, Read-Only)
            </h2>
            <p className="text-xs text-[#334E68]">
              Live read-only feed from Record Monitor (<span className="font-mono">COMP-09 / 8301</span>)
              and 2nd Log Monitor (<span className="font-mono">COMP-10 / 8302</span>). Unreachable
              monitors always display <strong>DEGRADED</strong> — never &ldquo;all clean&rdquo;.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void refresh()}
            disabled={loading}
            className="focus-ring rounded-lg bg-[#0F2942] px-4 py-2 text-xs font-semibold text-white hover:bg-[#193b5c] disabled:opacity-60"
          >
            {loading ? "Refreshing…" : "Refresh Monitors"}
          </button>
        </div>

        <div className="mt-3 flex flex-wrap gap-1.5">
          {KNOWN_ALERT_BADGES.map((code) => (
            <span
              key={code}
              className="rounded border border-[#E2E8F0] bg-[#F7F9FC] px-2 py-0.5 font-mono text-[11px] text-[#334E68]"
            >
              {code}
            </span>
          ))}
        </div>
      </section>

      <div className="grid gap-4 lg:grid-cols-2">
        <MonitorPanel
          title="COMP-09 · Record Monitor (8301)"
          subtitle="Cross-checks TB-1 snapshots against TB-2 log commitments, HMAC tags, backdating & RTI 30d deadlines."
          state={rmState}
        />
        <MonitorPanel
          title="COMP-10 · 2nd Log Monitor (8302)"
          subtitle="Compares TB-2 checkpoints against TB-3 witnesses for split views, consistency failures & 60s receipts."
          state={lmState}
        />
      </div>
    </div>
  );
};

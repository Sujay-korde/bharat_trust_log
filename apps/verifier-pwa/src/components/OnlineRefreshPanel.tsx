import React, { useState } from "react";
import { useI18n } from "../i18n/I18nContext";

interface HistoryVersion {
  leaf_index: number;
  event_id: string;
  event_type: string;
  version_state: string;
  submission_class: string;
  decision_time: string;
  submission_time: string;
  accepted_at: string;
  coverage_start_date: string | null;
  suspect: boolean;
}

interface HistoryDispute {
  leaf_index: number;
  event_id: string;
  event_type: string;
  accepted_at: string;
}

export interface RecordHistoryResponse {
  record_ref: string;
  domain: string | null;
  current_state: string;
  version: number;
  dispute_state: string;
  objection_flag: boolean;
  coverage_start_date: string | null;
  suspect: boolean;
  rti_overdue_30d: boolean;
  rti_responded_late?: boolean;
  versions: HistoryVersion[];
  disputes: HistoryDispute[];
  disclaimer?: string;
}

interface LatestCheckpointResponse {
  tree_size: number;
  root_hash_b64: string;
  timestamp: number;
  origin?: string;
}

const SEEDED_REVENUE_REF = "urn:btl:seed:rev-01";

interface OnlineRefreshPanelProps {
  recordRef: string;
  isOnline: boolean;
  isSampleTestVector?: boolean;
  onGoToManage?: (() => void) | undefined;
  onNetworkFailure?: (() => void) | undefined;
}

function stateBadgeClass(state: string): string {
  const lower = state.toLowerCase();
  if (lower.includes("revoked")) {
    return "bg-[#FEE2E2] text-[#991B1B]";
  }
  if (lower.includes("reinstated") || lower === "active" || lower.includes("responded")) {
    return "bg-[#E6F4F0] text-[#0B5D48]";
  }
  if (lower.includes("superseded") || lower.includes("dispute") || lower.includes("overdue")) {
    return "bg-[#FEF3C7] text-[#92400E]";
  }
  return "bg-[#F1F5F9] text-[#334E68]";
}

export const OnlineRefreshPanel: React.FC<OnlineRefreshPanelProps> = ({
  recordRef,
  isOnline,
  isSampleTestVector = false,
  onGoToManage,
  onNetworkFailure,
}) => {
  const { t } = useI18n();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<RecordHistoryResponse | null>(null);
  const [latestCheckpoint, setLatestCheckpoint] = useState<LatestCheckpointResponse | null>(null);

  const handleRefresh = async (targetRef: string) => {
    setLoading(true);
    setError(null);
    try {
      const encodedRef = encodeURIComponent(targetRef);
      const [histRes, cpRes] = await Promise.all([
        fetch(`/api/btl/v1/records/${encodedRef}/history`),
        fetch(`/api/btl/v1/checkpoints/latest`),
      ]);

      if (!histRes.ok) {
        if (histRes.status >= 500) {
          onNetworkFailure?.();
        }
        setError(
          histRes.status === 404
            ? t.refreshNotFound
            : `Online status check failed (HTTP ${histRes.status}).`
        );
        return;
      }
      const histJson = (await histRes.json()) as RecordHistoryResponse;
      setHistory(histJson);

      if (cpRes.ok) {
        const cpJson = (await cpRes.json()) as LatestCheckpointResponse;
        setLatestCheckpoint(cpJson);
      }
    } catch (err) {
      onNetworkFailure?.();
      setError(
        err instanceof Error
          ? err.message
          : "Unable to reach the public log service."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="btl-card p-5 md:p-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="text-base font-semibold text-[#0F2942]">{t.refreshTitle}</h3>
          <p className="mt-0.5 text-sm text-[#4A6178]">{t.refreshSubtitle}</p>
        </div>
        {!isSampleTestVector && (
          <button
            type="button"
            onClick={() => void handleRefresh(recordRef)}
            disabled={loading}
            className="focus-ring inline-flex h-10 items-center rounded-lg border border-[#CBD5E1] bg-white px-4 text-sm font-medium text-[#0F2942] transition-colors hover:border-[#0F2942] hover:bg-[#F7F9FC] disabled:cursor-not-allowed disabled:opacity-60"
          >
            {loading ? t.refreshChecking : t.refreshBtn}
          </button>
        )}
      </div>

      {isSampleTestVector && (
        <div
          data-testid="sample-vector-online-notice"
          className="mt-3 rounded-xl border border-[#CBD5E1] bg-[#F7F9FC] px-4 py-3.5 text-sm text-[#334E68]"
        >
          <p>
            Standalone test vector — not seeded on the live demo log. Issue a live synthetic record
            or inspect a seeded Revenue record to check live lineage.
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={loading}
              onClick={() => void handleRefresh(SEEDED_REVENUE_REF)}
              className="focus-ring inline-flex h-9 items-center rounded-lg border border-[#0F2942]/25 bg-white px-3.5 text-xs font-semibold text-[#0F2942] transition-colors hover:border-[#0F2942] hover:bg-[#EEF3F9] disabled:cursor-not-allowed disabled:opacity-60"
            >
              {loading ? t.refreshChecking : `Inspect seeded record ${SEEDED_REVENUE_REF}`}
            </button>
            {onGoToManage && (
              <button
                type="button"
                onClick={onGoToManage}
                className="focus-ring inline-flex h-9 items-center rounded-lg px-3 text-xs font-semibold text-[#334E68] underline underline-offset-2 hover:text-[#0F2942]"
              >
                Open Department Officer
              </button>
            )}
          </div>
        </div>
      )}

      {!isOnline && !history && !error && (
        <p className="mt-3 rounded-lg bg-[#FEF3C7]/70 px-3 py-2 text-xs text-[#92400E]">
          {t.refreshOfflineHint}
        </p>
      )}

      {error && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-[#B91C1C]/30 bg-[#FEE2E2] px-3.5 py-2.5 text-sm text-[#991B1B]"
        >
          {error}
        </div>
      )}

      {history && (
        <div
          data-testid="online-lineage-panel"
          className="mt-5 space-y-4 border-t border-[#E2E8F0] pt-4"
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-[#4A6178]">{t.refreshLatestStatus}</span>
            <span
              data-testid="online-current-state"
              className={`inline-flex rounded-full px-3 py-0.5 text-xs font-bold ${stateBadgeClass(history.current_state)}`}
            >
              {history.current_state}
            </span>
            {history.dispute_state !== "No Dispute" && (
              <span className="inline-flex rounded-full bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]">
                {t.refreshDisputePrefix} {history.dispute_state}
              </span>
            )}
            {history.suspect && (
              <span className="inline-flex rounded-full bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]">
                {t.badgeSuspect}
              </span>
            )}
            {history.rti_overdue_30d && (
              <span className="inline-flex rounded-full bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]">
                {t.refreshRtiOverdue}
              </span>
            )}
            {history.rti_responded_late && (
              <span className="inline-flex rounded-full bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]">
                {t.refreshRtiLate}
              </span>
            )}
            {latestCheckpoint && (
              <span className="ml-auto font-mono text-xs text-[#4A6178]">
                {t.refreshTreeSize} {latestCheckpoint.tree_size}
              </span>
            )}
          </div>

          <ol className="divide-y divide-[#E2E8F0] rounded-xl border border-[#E2E8F0]" aria-label="Record version timeline">
            {history.versions.map((v, idx) => (
              <li
                key={v.event_id}
                className="flex flex-wrap items-center justify-between gap-2 bg-[#F7F9FC]/60 px-4 py-2.5 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-[#0F2942]">v{idx + 1}</span>
                  <span
                    className={`inline-flex rounded-full px-2 py-0.5 font-semibold ${stateBadgeClass(v.version_state)}`}
                  >
                    {v.version_state}
                  </span>
                  <span className="font-mono text-[#4A6178]">
                    leaf #{v.leaf_index} · {v.event_type}
                  </span>
                  {v.submission_class !== "NORMAL" && (
                    <span className="rounded bg-[#FEF3C7] px-1.5 py-0.5 font-medium text-[#92400E]">
                      {v.submission_class}
                    </span>
                  )}
                  {v.suspect && (
                    <span className="rounded bg-[#FEF3C7] px-1.5 py-0.5 font-medium text-[#92400E]">
                      {t.badgeSuspect}
                    </span>
                  )}
                </div>
                <span className="font-mono text-[#4A6178]">{v.accepted_at}</span>
              </li>
            ))}
          </ol>

          {history.disputes.length > 0 && (
            <div className="rounded-xl border border-[#B45309]/25 bg-[#FEF3C7]/45 px-4 py-3">
              <h4 className="mb-1 text-xs font-semibold text-[#92400E]">
                {t.refreshOpenDisputes} ({history.disputes.length})
              </h4>
              <ul className="space-y-1 font-mono text-xs text-[#0F2942]">
                {history.disputes.map((d) => (
                  <li key={d.event_id}>
                    leaf #{d.leaf_index} · {d.event_type} · {d.accepted_at}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </section>
  );
};

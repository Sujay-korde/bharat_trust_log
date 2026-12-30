import React, { useState } from "react";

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

interface OnlineRefreshPanelProps {
  recordRef: string;
  isOnline: boolean;
}

function stateBadgeClass(state: string): string {
  const lower = state.toLowerCase();
  if (lower.includes("revoked")) {
    return "border-[#B91C1C]/40 bg-[#FEE2E2] text-[#991B1B]";
  }
  if (lower.includes("reinstated") || lower === "active" || lower.includes("responded")) {
    return "border-[#0E7A5F]/40 bg-[#E6F4F0] text-[#0B5D48]";
  }
  if (lower.includes("superseded") || lower.includes("dispute") || lower.includes("overdue")) {
    return "border-[#B45309]/40 bg-[#FEF3C7] text-[#92400E]";
  }
  return "border-[#E2E8F0] bg-[#F7F9FC] text-[#334E68]";
}

export const OnlineRefreshPanel: React.FC<OnlineRefreshPanelProps> = ({
  recordRef,
  isOnline,
}) => {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<RecordHistoryResponse | null>(null);
  const [latestCheckpoint, setLatestCheckpoint] = useState<LatestCheckpointResponse | null>(null);

  const handleRefresh = async () => {
    setLoading(true);
    setError(null);
    try {
      const encodedRef = encodeURIComponent(recordRef);
      const [histRes, cpRes] = await Promise.all([
        fetch(`/api/btl/v1/records/${encodedRef}/history`),
        fetch(`/api/btl/v1/checkpoints/latest`),
      ]);

      if (!histRes.ok) {
        throw new Error(
          histRes.status === 404
            ? "Record reference not found on connected TB-2 log."
            : `History lookup failed (HTTP ${histRes.status}).`
        );
      }
      const histJson = (await histRes.json()) as RecordHistoryResponse;
      setHistory(histJson);

      if (cpRes.ok) {
        const cpJson = (await cpRes.json()) as LatestCheckpointResponse;
        setLatestCheckpoint(cpJson);
      }
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to reach the local BTL log service. Offline result remains valid only as of the saved checkpoint."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="rounded-xl border border-[#E2E8F0] bg-white p-5 shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-[#0F2942]">
            Optional Online Status &amp; Lineage Refresh
          </h3>
          <p className="text-xs text-[#334E68]">
            Never called during offline verification. Click below when connected to check for later
            corrections, revocations, reinstatements, disputes, or RTI deadline flags.
          </p>
        </div>
        <button
          type="button"
          onClick={handleRefresh}
          disabled={loading}
          className="focus-ring rounded-lg bg-[#0F2942] px-4 py-2 text-sm font-medium text-white hover:bg-[#193b5c] disabled:cursor-not-allowed disabled:opacity-60"
        >
          {loading ? "Checking…" : "Check Latest Status & Lineage Online"}
        </button>
      </div>

      {!isOnline && !history && !error && (
        <p className="mt-3 rounded-lg border border-[#B45309]/30 bg-[#FEF3C7] px-3 py-2 text-xs text-[#92400E]">
          Browser reports offline mode. Online lineage refresh is unavailable until reconnected.
        </p>
      )}

      {error && (
        <div
          role="alert"
          className="mt-3 rounded-lg border border-[#B91C1C]/30 bg-[#FEE2E2] px-3 py-2 text-sm text-[#991B1B]"
        >
          {error}
        </div>
      )}

      {history && (
        <div data-testid="online-lineage-panel" className="mt-4 space-y-4 border-t border-[#E2E8F0] pt-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-[#334E68]">Latest Log Status:</span>
            <span
              data-testid="online-current-state"
              className={`inline-flex rounded-full border px-3 py-0.5 text-sm font-bold ${stateBadgeClass(history.current_state)}`}
            >
              {history.current_state}
            </span>
            {history.dispute_state !== "No Dispute" && (
              <span className="inline-flex rounded-full border border-[#B45309]/40 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]">
                Dispute: {history.dispute_state}
              </span>
            )}
            {history.suspect && (
              <span className="inline-flex rounded-full border border-[#B45309]/40 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]">
                Suspect Key Window
              </span>
            )}
            {history.rti_overdue_30d && (
              <span className="inline-flex rounded-full border border-[#B45309]/40 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]">
                RTI_overdue_30d — No logged response within 30 days
              </span>
            )}
            {history.rti_responded_late && (
              <span className="inline-flex rounded-full border border-[#B45309]/40 bg-[#FEF3C7] px-2.5 py-0.5 text-xs font-semibold text-[#92400E]">
                RTI_responded_late — Logged response after 30-day window
              </span>
            )}
            {latestCheckpoint && (
              <span className="ml-auto font-mono text-xs text-[#334E68]">
                Latest tree size: {latestCheckpoint.tree_size}
              </span>
            )}
          </div>

          <ol className="space-y-2" aria-label="Record lineage timeline">
            {history.versions.map((v) => (
              <li
                key={v.event_id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#E2E8F0] bg-[#F7F9FC] px-3 py-2 text-xs"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono font-semibold text-[#0F2942]">
                    leaf #{v.leaf_index}
                  </span>
                  <span
                    className={`inline-flex rounded-full border px-2 py-0.5 font-semibold ${stateBadgeClass(v.version_state)}`}
                  >
                    {v.version_state}
                  </span>
                  <span className="font-mono text-[#334E68]">{v.event_type}</span>
                  {v.submission_class !== "NORMAL" && (
                    <span className="rounded bg-[#FEF3C7] px-1.5 py-0.5 font-semibold text-[#92400E]">
                      {v.submission_class}
                    </span>
                  )}
                  {v.suspect && (
                    <span className="rounded bg-[#FEF3C7] px-1.5 py-0.5 font-semibold text-[#92400E]">
                      Suspect
                    </span>
                  )}
                </div>
                <span className="font-mono text-[#334E68]">{v.accepted_at}</span>
              </li>
            ))}
          </ol>

          {history.disputes.length > 0 && (
            <div className="rounded-lg border border-[#B45309]/30 bg-[#FEF3C7]/40 p-3">
              <h4 className="mb-1.5 text-xs font-semibold text-[#92400E]">
                Linked Holder Disputes ({history.disputes.length})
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

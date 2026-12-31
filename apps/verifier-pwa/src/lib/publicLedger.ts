/**
 * Pure read-only aggregator building the citizen/auditor Public Ledger
 * strictly from real public TB-2 entries, C2SP checkpoints, and TB-3 monitor feeds.
 * Zero private keys, zero nonces, zero fabricated rows.
 */

export type LedgerDepartment = "revenue" | "rti" | "land";
export type LedgerCheckTone = "ok" | "warn" | "alert";

export interface LedgerTimelineItem {
  leafIndex: number;
  eventId: string;
  eventType: string;
  label: string;
  date: string;
  submissionClass: string;
}

export interface LedgerAlert {
  alert_id?: string;
  alert_code: string;
  severity?: string;
  org_id?: string | null;
  record_ref?: string | null;
  event_id?: string | null;
  leaf_index?: number | null;
  mismatch_summary?: string;
  summary?: string;
  evidence?: Record<string, unknown>;
  created_at_utc?: string;
  detected_at_utc?: string;
}

export interface LedgerRow {
  recordRef: string;
  shortTitle: string;
  department: LedgerDepartment;
  departmentLabel: string;
  statusLabel: string;
  lastLoggedDate: string;
  lastLoggedIso: string;
  checkLabel: string;
  checkTone: LedgerCheckTone;
  needsAttention: boolean;
  latestEventId: string;
  latestLeafIndex: number;
  signedByLabel: string;
  commitmentShort: string;
  submissionClass: string;
  timeline: LedgerTimelineItem[];
  alerts: LedgerAlert[];
  elapsedDays: number | null;
}

export interface LedgerSnapshot {
  rows: LedgerRow[];
  totalRecords: number;
  attentionCount: number;
  witnessesAgreed: number;
  latestTreeSize: number;
  latestCheckpointIso: string | null;
  rmReachable: boolean;
  lmReachable: boolean;
  rmError: string | null;
  lmError: string | null;
  rmAlerts: LedgerAlert[];
  lmAlerts: LedgerAlert[];
}

interface RawEntry {
  leaf_index: number;
  event_id: string;
  source: string;
  event_type: string;
  canonical_hash: string;
  envelope_bytes_b64: string;
  submission_class: string;
  accepted_at: string;
}

function decodeEnvelope(b64: string): Record<string, unknown> | null {
  try {
    const raw = atob(b64);
    const parsed = JSON.parse(raw) as unknown;
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function departmentFromSource(source: string, eventType: string): LedgerDepartment {
  if (source.includes("rti") || eventType.startsWith("gov.rti.")) return "rti";
  if (source.includes("land") || eventType.startsWith("gov.land.")) return "land";
  return "revenue";
}

function departmentDisplayName(dept: LedgerDepartment): string {
  if (dept === "rti") return "RTI";
  if (dept === "land") return "Land";
  return "Revenue";
}

function humanEventLabel(eventType: string): string {
  const map: Record<string, string> = {
    "gov.record.issued": "Issued",
    "gov.record.corrected": "Corrected",
    "gov.record.revoked": "Revoked",
    "gov.record.reinstated": "Reinstated",
    "gov.record.dispute.raised": "Dispute Raised",
    "gov.record.dispute.resolved": "Dispute Resolved",
    "gov.rti.application.received": "Application Received",
    "gov.rti.application.assigned": "Assigned to Officer",
    "gov.rti.application.transferred": "Transferred",
    "gov.rti.response.issued": "Reply Issued",
    "gov.rti.response.supplemented": "Supplementary Reply",
    "gov.rti.appeal.received": "Appeal Received",
    "gov.rti.appeal.decided": "Appeal Decided",
    "gov.land.deed.registered": "Deed Registered",
    "gov.land.mutation.initiated": "Mutation Initiated",
    "gov.land.notice.issued": "Notice Issued",
    "gov.land.notice.served": "Notice Served",
    "gov.land.objection.recorded": "Objection Recorded",
    "gov.land.mutation.certified": "Mutation Certified",
    "gov.land.ror.updated": "Record Updated",
    "gov.land.mutation.corrected": "Mutation Corrected",
  };
  return map[eventType] ?? eventType.replaceAll(".", " ");
}

function shortTitleFor(dept: LedgerDepartment, recordType: string | null): string {
  if (recordType === "income_certificate") return "Income Certificate";
  if (recordType === "domicile_certificate") return "Domicile Certificate";
  if (recordType === "caste_certificate") return "Caste Certificate";
  if (dept === "rti") return "RTI Request";
  if (dept === "land") return "Land Mutation";
  return "Public Certificate";
}

function extractCommitment(data: Record<string, unknown>): string {
  for (const k of [
    "record_commitment",
    "case_commitment",
    "deed_commitment",
    "response_commitment",
    "order_commitment",
    "ror_commitment",
  ]) {
    const val = data[k];
    if (typeof val === "string" && val.length > 0) {
      return val.length > 20 ? `${val.slice(0, 12)}…${val.slice(-6)}` : val;
    }
  }
  return "—";
}

function alertPlainLabel(code: string): string {
  const map: Record<string, string> = {
    tampered: "Changed after logging",
    deleted: "Deleted from DB",
    unlogged: "Not logged",
    backdated: "Date altered",
    wrong_hmac_tag: "Tag mismatch",
    RTI_overdue_30d: "Overdue (>30d)",
    RTI_responded_late: "Late reply",
    split_view_detected: "Split history",
    receipt_timeout_60s: "Missing entry",
  };
  return map[code] ?? code.replaceAll("_", " ");
}

function formatShortDate(iso: string): string {
  return iso.length >= 10 ? iso.slice(0, 10) : iso;
}

export async function fetchAuditLedger(): Promise<LedgerSnapshot> {
  const safeJson = async (url: string): Promise<{ ok: boolean; status: number; data: Record<string, unknown> }> => {
    try {
      const res = await fetch(url);
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      return { ok: res.ok, status: res.status, data };
    } catch {
      return { ok: false, status: 0, data: {} };
    }
  };

  const [rmStatus, rmAlertsRes, lmStatus, lmAlertsRes, cpRes] = await Promise.all([
    safeJson("/api/rm/monitor/v1/status"),
    safeJson("/api/rm/monitor/v1/alerts"),
    safeJson("/api/lm/monitor/v1/status"),
    safeJson("/api/lm/monitor/v1/alerts"),
    safeJson("/api/btl/v1/checkpoints/latest"),
  ]);

  const rmReachable = rmStatus.ok && rmAlertsRes.ok;
  const lmReachable = lmStatus.ok && lmAlertsRes.ok;
  const rmAlerts = rmReachable && Array.isArray(rmAlertsRes.data.alerts)
    ? (rmAlertsRes.data.alerts as LedgerAlert[])
    : [];
  const lmAlerts = lmReachable && Array.isArray(lmAlertsRes.data.alerts)
    ? (lmAlertsRes.data.alerts as LedgerAlert[])
    : [];

  const cosigs = Array.isArray(cpRes.data.cosignatures) ? cpRes.data.cosignatures : [];
  const witnessesAgreed = cpRes.ok ? cosigs.length : 0;
  const latestTreeSize =
    typeof cpRes.data.tree_size === "number"
      ? cpRes.data.tree_size
      : typeof lmStatus.data.last_seen_tree_size === "number"
        ? lmStatus.data.last_seen_tree_size
        : 0;
  const latestCheckpointIso =
    typeof cpRes.data.timestamp_unix === "number"
      ? new Date(cpRes.data.timestamp_unix * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC"
      : null;

  // Fetch exact bounded range (<= tree_size - 1) so TB-2 never returns RANGE_OUT_OF_BOUNDS
  const entriesRes =
    latestTreeSize > 0
      ? await safeJson(`/api/btl/v1/entries?start=0&end=${Math.min(latestTreeSize - 1, 499)}`)
      : { ok: true, status: 200, data: { entries: [] } };

  // Group alerts by record_ref / event_id for direct row matching
  const alertsByRef = new Map<string, LedgerAlert[]>();
  const alertsByEvent = new Map<string, LedgerAlert[]>();
  for (const a of [...rmAlerts, ...lmAlerts]) {
    if (typeof a.record_ref === "string" && a.record_ref) {
      alertsByRef.set(a.record_ref, [...(alertsByRef.get(a.record_ref) ?? []), a]);
    }
    if (typeof a.event_id === "string" && a.event_id) {
      alertsByEvent.set(a.event_id, [...(alertsByEvent.get(a.event_id) ?? []), a]);
    }
  }

  const rawEntries =
    entriesRes.ok && Array.isArray(entriesRes.data.entries)
      ? (entriesRes.data.entries as RawEntry[])
      : [];

  const grouped = new Map<
    string,
    {
      dept: LedgerDepartment;
      recordType: string | null;
      timeline: LedgerTimelineItem[];
      latestEventId: string;
      latestLeafIndex: number;
      latestIso: string;
      latestSigCount: number;
      latestCommitment: string;
      latestSubClass: string;
      alerts: LedgerAlert[];
    }
  >();

  for (const entry of rawEntries) {
    if (entry.event_type.startsWith("gov.issuer.key.")) continue;
    const env = decodeEnvelope(entry.envelope_bytes_b64);
    const subject = typeof env?.subject === "string" ? env.subject : entry.event_id;
    const data = env?.data && typeof env.data === "object" ? (env.data as Record<string, unknown>) : {};
    const sigs = Array.isArray(env?.signatures) ? env.signatures : [];
    const dept = departmentFromSource(entry.source, entry.event_type);
    const recType = typeof data.record_type === "string" ? data.record_type : null;
    const timelineItem: LedgerTimelineItem = {
      leafIndex: entry.leaf_index,
      eventId: entry.event_id,
      eventType: entry.event_type,
      label: humanEventLabel(entry.event_type),
      date: formatShortDate(entry.accepted_at),
      submissionClass: entry.submission_class,
    };

    const existing = grouped.get(subject);
    const evtAlerts = alertsByEvent.get(entry.event_id) ?? [];
    if (!existing) {
      const refAlerts = alertsByRef.get(subject) ?? [];
      const mergedAlerts = [...refAlerts, ...evtAlerts].filter(
        (a, idx, arr) =>
          arr.findIndex(
            (x) =>
              x.alert_code === a.alert_code &&
              x.record_ref === a.record_ref &&
              x.event_id === a.event_id
          ) === idx
      );
      grouped.set(subject, {
        dept,
        recordType: recType,
        timeline: [timelineItem],
        latestEventId: entry.event_id,
        latestLeafIndex: entry.leaf_index,
        latestIso: entry.accepted_at,
        latestSigCount: sigs.length,
        latestCommitment: extractCommitment(data),
        latestSubClass: entry.submission_class,
        alerts: mergedAlerts,
      });
    } else {
      existing.timeline.push(timelineItem);
      if (recType && !existing.recordType) existing.recordType = recType;
      if (!entry.event_type.startsWith("gov.record.dispute.")) {
        existing.latestEventId = entry.event_id;
        existing.latestLeafIndex = entry.leaf_index;
        existing.latestIso = entry.accepted_at;
        existing.latestSigCount = sigs.length;
        existing.latestCommitment = extractCommitment(data);
        existing.latestSubClass = entry.submission_class;
      }
      for (const a of evtAlerts) {
        if (!existing.alerts.some((x) => x.alert_code === a.alert_code && x.event_id === a.event_id)) {
          existing.alerts.push(a);
        }
      }
    }
  }

  const rows: LedgerRow[] = [];
  for (const [recordRef, g] of grouped.entries()) {
    const domainTimeline = g.timeline.filter((x) => !x.eventType.startsWith("gov.record.dispute."));
    const lastDomain = domainTimeline[domainTimeline.length - 1] ?? g.timeline[g.timeline.length - 1]!;
    const hasDisputeOpen =
      g.timeline.some((x) => x.eventType === "gov.record.dispute.raised") &&
      !g.timeline.some((x) => x.eventType === "gov.record.dispute.resolved");

    let checkLabel = "Matches log";
    let checkTone: LedgerCheckTone = "ok";
    let needsAttention = false;
    let elapsedDays: number | null = null;

    if (g.alerts.length > 0) {
      const top = g.alerts[0]!;
      checkLabel = alertPlainLabel(top.alert_code);
      const sev = (top.severity ?? "").toUpperCase();
      checkTone = sev === "CRITICAL" ? "alert" : "warn";
      needsAttention = true;
      if (typeof top.evidence?.elapsed_days === "number") {
        elapsedDays = top.evidence.elapsed_days;
      }
    } else if (hasDisputeOpen) {
      checkLabel = "Dispute open";
      checkTone = "warn";
      needsAttention = true;
    } else if (g.latestSubClass === "LATE_SUBMISSION") {
      checkLabel = "Submitted late";
      checkTone = "warn";
    } else if (g.latestSubClass === "BACKFILL") {
      checkLabel = "Historical entry";
      checkTone = "warn";
    }

    rows.push({
      recordRef,
      shortTitle: shortTitleFor(g.dept, g.recordType),
      department: g.dept,
      departmentLabel: departmentDisplayName(g.dept),
      statusLabel: lastDomain.label,
      lastLoggedDate: formatShortDate(g.latestIso),
      lastLoggedIso: g.latestIso,
      checkLabel,
      checkTone,
      needsAttention,
      latestEventId: g.latestEventId,
      latestLeafIndex: g.latestLeafIndex,
      signedByLabel: g.latestSigCount >= 2 ? "2 authorized officers" : "1 authorized office",
      commitmentShort: g.latestCommitment,
      submissionClass: g.latestSubClass,
      timeline: g.timeline,
      alerts: g.alerts,
      elapsedDays,
    });
  }

  // Sort flagged rows first, then newest leaf index first
  rows.sort((a, b) => {
    if (a.needsAttention !== b.needsAttention) return a.needsAttention ? -1 : 1;
    return b.latestLeafIndex - a.latestLeafIndex;
  });

  const attentionCount = rows.filter((r) => r.needsAttention).length;

  return {
    rows,
    totalRecords: rows.length,
    attentionCount,
    witnessesAgreed,
    latestTreeSize,
    latestCheckpointIso,
    rmReachable,
    lmReachable,
    rmError: rmReachable ? null : "Record monitor unreachable",
    lmError: lmReachable ? null : "Log monitor unreachable",
    rmAlerts,
    lmAlerts,
  };
}

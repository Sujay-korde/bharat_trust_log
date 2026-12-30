import React, { useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n/I18nContext";
import { demoFetch, type DeptProxyPrefix } from "../lib/demoSession";

export type DeptSection = "revenue" | "rti" | "land";
type FilterKey = "all" | DeptSection | "lookup";
type LookupTab = "history" | "proof" | "bundle";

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

interface TimelineStep {
  event_type: string;
  event_id: string;
  status: string;
  roles_signed?: string[] | undefined;
  http_status?: number | undefined;
}

interface TabData {
  out: string | null;
  err: string | null;
  loading: boolean;
  isBundle?: boolean;
}

interface DemoConsoleViewProps {
  isOnline: boolean;
  focusSection?: DeptSection | null;
  initialLookupRef?: string | null;
  initialLookupEventId?: string | null;
  onConsumeInitialLookup?: () => void;
  onVerifyBundle?: (json: string) => void;
}

const LAND_STAGES = [
  "Registered",
  "Mutation Initiated",
  "Notice Issued",
  "Notice Served",
  "Mutation Certified",
  "RoR Updated",
] as const;

function downloadJsonFile(content: string, filename: string): void {
  const blob = new Blob([content], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

const DualSignBadge: React.FC<{ roles?: string[] | undefined }> = ({ roles }) => {
  const hasPrep = roles?.includes("preparer") || roles?.includes("reviewer");
  const hasAppr = roles?.includes("approver");
  return (
    <div
      data-testid="dual-sign-handoff"
      className="inline-flex flex-wrap items-center gap-1.5 rounded-full border border-[#0E7A5F]/25 bg-[#E6F4F0]/60 px-2.5 py-1 text-[11px] font-semibold text-[#0B5D48]"
    >
      <span>{hasPrep ? "✓" : "○"} Preparer/Reviewer signed</span>
      <span aria-hidden="true">→</span>
      <span>{hasAppr ? "✓" : "○"} Approver co-signed</span>
    </div>
  );
};

async function postDeptJson(
  url: string,
  body: Record<string, unknown>
): Promise<{ ok: boolean; status: number; data: Record<string, unknown> }> {
  let res: Response;
  if (url.startsWith("/api/rev/")) {
    res = await demoFetch(
      "/api/rev",
      url.slice("/api/rev".length),
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      },
      "officer"
    );
  } else if (url.startsWith("/api/rti/")) {
    res = await demoFetch(
      "/api/rti",
      url.slice("/api/rti".length),
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      },
      "officer"
    );
  } else if (url.startsWith("/api/land/")) {
    res = await demoFetch(
      "/api/land",
      url.slice("/api/land".length),
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      },
      "officer"
    );
  } else {
    res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  }
  let data: Record<string, unknown> = {};
  try {
    data = (await res.json()) as Record<string, unknown>;
  } catch {
    data = {};
  }
  return { ok: res.ok, status: res.status, data };
}

export const DemoConsoleView: React.FC<DemoConsoleViewProps> = ({
  isOnline,
  focusSection = null,
  initialLookupRef = null,
  initialLookupEventId = null,
  onConsumeInitialLookup,
  onVerifyBundle,
}) => {
  const { t } = useI18n();
  const [filter, setFilter] = useState<FilterKey>(focusSection ?? "all");
  const [health, setHealth] = useState<DeptHealth | null>(null);
  const [healthLoading, setHealthLoading] = useState(false);
  const [healthOpen, setHealthOpen] = useState(false);

  // MH Revenue state (Aaple Sarkar workflow-inspired synthetic model)
  const [recordType, setRecordType] = useState("income_certificate");
  const [inboxHandle, setInboxHandle] = useState("citizen-demo-01");
  const [band, setBand] = useState("SYNTH_BAND_A");
  const [subClass, setSubClass] = useState("NORMAL");
  const [revRef, setRevRef] = useState("");
  const [revEventId, setRevEventId] = useState("");
  const [revRoles, setRevRoles] = useState<string[]>([]);
  const [revTimeline, setRevTimeline] = useState<TimelineStep[]>([]);
  const [revBusy, setRevBusy] = useState(false);
  const [revErr, setRevErr] = useState<string | null>(null);
  const [revLastOut, setRevLastOut] = useState<string | null>(null);
  const [revJsonOpen, setRevJsonOpen] = useState(false);
  const [inboxMsgs, setInboxMsgs] = useState<InboxMessage[] | null>(null);
  const [inboxErr, setInboxErr] = useState<string | null>(null);

  // Citizen dispute state
  const [dispRef, setDispRef] = useState("");
  const [dispEventId, setDispEventId] = useState("");
  const [dispReason, setDispReason] = useState("FACTUAL_ERROR");
  const [dispId, setDispId] = useState("");
  const [dispRaisedEventId, setDispRaisedEventId] = useState("");
  const [dispOut, setDispOut] = useState<string | null>(null);
  const [dispErr, setDispErr] = useState<string | null>(null);

  // RTI state (RTI Online MH v2.0 workflow-inspired synthetic model)
  const [rtiHandle, setRtiHandle] = useState("rti-citizen-demo-01");
  const [rtiRequestText, setRtiRequestText] = useState("SYNTH_PRIVATE_REQUEST_DEMO");
  const [rtiReplyText, setRtiReplyText] = useState("SYNTH_PRIVATE_REPLY_DEMO");
  const [rtiRef, setRtiRef] = useState("");
  const [rtiLastEventId, setRtiLastEventId] = useState("");
  const [rtiTimeline, setRtiTimeline] = useState<TimelineStep[]>([]);
  const [rtiBusy, setRtiBusy] = useState(false);
  const [rtiErr, setRtiErr] = useState<string | null>(null);
  const [rtiPublicProofText, setRtiPublicProofText] = useState<string | null>(null);

  // Land state (Mahabhumi e-Ferfar workflow-inspired synthetic model)
  const [landHandle, setLandHandle] = useState("land-citizen-demo-01");
  const [landParcel, setLandParcel] = useState(() => `DEMO-SURVEY-${Math.floor(300 + Math.random() * 600)}/A`);
  const [landRef, setLandRef] = useState("");
  const [landStage, setLandStage] = useState<string | null>(null);
  const [landTimeline, setLandTimeline] = useState<TimelineStep[]>([]);
  const [landBusy, setLandBusy] = useState(false);
  const [landErr, setLandErr] = useState<string | null>(null);
  const [landNegResult, setLandNegResult] = useState<{
    status: number;
    error_code: string;
    message: string;
    label: string;
  } | null>(null);

  // 3 Non-overlapping Lookup Tabs
  const [lookupTab, setLookupTab] = useState<LookupTab>("history");
  const [lookupRef, setLookupRef] = useState("");
  const [lookupEventId, setLookupEventId] = useState("");
  const [lookupSourceDept, setLookupSourceDept] = useState<DeptSection>("revenue");
  const [tabStates, setTabStates] = useState<Record<LookupTab, TabData>>({
    history: { out: null, err: null, loading: false },
    proof: { out: null, err: null, loading: false },
    bundle: { out: null, err: null, loading: false, isBundle: false },
  });
  const [copiedTab, setCopiedTab] = useState<LookupTab | null>(null);

  const revenueRef = useRef<HTMLElement>(null);
  const rtiRefEl = useRef<HTMLElement>(null);
  const landRefEl = useRef<HTMLElement>(null);
  const lookupSecRef = useRef<HTMLElement>(null);

  useEffect(() => {
    if (!focusSection) return;
    setFilter(focusSection);
    const target =
      focusSection === "revenue"
        ? revenueRef.current
        : focusSection === "rti"
          ? rtiRefEl.current
          : landRefEl.current;
    if (target && typeof target.scrollIntoView === "function") {
      target.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }, [focusSection]);

  const setTabState = (tab: LookupTab, patch: Partial<TabData>) => {
    setTabStates((prev) => ({ ...prev, [tab]: { ...prev[tab], ...patch } }));
  };

  const fetchHistory = async (targetRef: string) => {
    const clean = targetRef.trim();
    if (!clean) return;
    setLookupRef(clean);
    setLookupTab("history");
    setTabState("history", { loading: true, err: null });
    try {
      const res = await fetch(`/api/btl/v1/records/${encodeURIComponent(clean)}/history`);
      const json = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${String(json.error_code ?? JSON.stringify(json))}`);
      setTabState("history", { out: JSON.stringify(json, null, 2), err: null, loading: false });
    } catch (err) {
      setTabState("history", {
        out: null,
        err: err instanceof Error ? err.message : "History lookup failed.",
        loading: false,
      });
    }
  };

  const fetchProof = async (targetEvt: string) => {
    const clean = targetEvt.trim();
    if (!clean) return;
    setLookupEventId(clean);
    setLookupTab("proof");
    setTabState("proof", { loading: true, err: null });
    try {
      const res = await fetch(`/api/btl/v1/proofs/${encodeURIComponent(clean)}`);
      const json = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${String(json.error_code ?? JSON.stringify(json))}`);
      setTabState("proof", { out: JSON.stringify(json, null, 2), err: null, loading: false });
    } catch (err) {
      setTabState("proof", {
        out: null,
        err: err instanceof Error ? err.message : "Log proof lookup failed.",
        loading: false,
      });
    }
  };

  const fetchBundle = async (targetEvt: string, dept: DeptSection = lookupSourceDept) => {
    const clean = targetEvt.trim();
    if (!clean) return;
    setLookupEventId(clean);
    setLookupTab("bundle");
    setTabState("bundle", { loading: true, err: null, isBundle: false });
    const prefix: DeptProxyPrefix =
      dept === "rti" ? "/api/rti" : dept === "land" ? "/api/land" : "/api/rev";
    try {
      const res = await demoFetch(
        prefix,
        `/dept/bundles/${encodeURIComponent(clean)}`,
        { method: "GET" },
        "officer"
      );
      const json = (await res.json()) as Record<string, unknown>;
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${String(json.error_code ?? JSON.stringify(json))}`);
      const isBundle = Array.isArray(json.type) && json.type.includes("BtlProofBundle");
      setTabState("bundle", {
        out: JSON.stringify(json, null, 2),
        err: null,
        loading: false,
        isBundle,
      });
    } catch (err) {
      setTabState("bundle", {
        out: null,
        err: err instanceof Error ? err.message : "Proof file download failed.",
        loading: false,
        isBundle: false,
      });
    }
  };

  useEffect(() => {
    if (!initialLookupRef && !initialLookupEventId) return;
    if (initialLookupEventId) {
      setLookupEventId(initialLookupEventId);
      void fetchProof(initialLookupEventId);
    } else if (initialLookupRef) {
      setLookupRef(initialLookupRef);
      void fetchHistory(initialLookupRef);
    }
    onConsumeInitialLookup?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialLookupRef, initialLookupEventId]);

  const checkHealth = async () => {
    setHealthLoading(true);
    setHealthOpen(true);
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

  // --- Revenue Actions ---
  const runRevAction = async (url: string, body: Record<string, unknown>, isIssue = false) => {
    setRevBusy(true);
    setRevErr(null);
    try {
      const { ok, status, data } = await postDeptJson(url, { ...body, sync_submit: true });
      if (!ok) {
        throw new Error(`HTTP ${status}: ${String(data.error_code ?? "")} ${String(data.message ?? "")}`.trim());
      }
      setRevLastOut(JSON.stringify(data, null, 2));
      setRevJsonOpen(true);
      const rRef = typeof data.record_ref === "string" ? data.record_ref : revRef;
      const eId = typeof data.event_id === "string" ? data.event_id : "";
      const roles = Array.isArray(data.roles_signed) ? data.roles_signed.map(String) : [];
      if (rRef) {
        setRevRef(rRef);
        setDispRef(rRef);
        setLookupRef(rRef);
        setLookupSourceDept("revenue");
      }
      if (eId) {
        setRevEventId(eId);
        if (isIssue) setDispEventId(eId);
        setLookupEventId(eId);
      }
      if (roles.length) setRevRoles(roles);
      const step: TimelineStep = {
        event_type: String(data.event_type ?? "gov.record.updated"),
        event_id: eId,
        status: String(data.workflow_status ?? data.state ?? "Accepted"),
        roles_signed: roles,
        http_status: status,
      };
      setRevTimeline((prev) => (isIssue ? [step] : [...prev, step]));
    } catch (err) {
      setRevErr(err instanceof Error ? err.message : "Revenue action failed.");
    } finally {
      setRevBusy(false);
    }
  };

  const handleLoadInbox = async () => {
    setInboxErr(null);
    try {
      const res = await demoFetch(
        "/api/rev",
        `/dept/inbox/${encodeURIComponent(inboxHandle)}`,
        { method: "GET" },
        "officer"
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as { messages: InboxMessage[] };
      setInboxMsgs(json.messages ?? []);
    } catch (err) {
      setInboxErr(err instanceof Error ? err.message : "Could not load the Alert Inbox.");
    }
  };

  const handleDispute = async (e: React.FormEvent) => {
    e.preventDefault();
    setDispOut(null);
    setDispErr(null);
    try {
      const { ok, status, data } = await postDeptJson("/api/rev/dept/disputes/submit", {
        record_ref: dispRef.trim(),
        target_event_id: dispEventId.trim(),
        reason_code: dispReason.trim(),
      });
      if (!ok) throw new Error(`HTTP ${status}: ${String(data.error_code ?? JSON.stringify(data))}`);
      setDispOut(JSON.stringify(data, null, 2));
      if (typeof data.dispute_id === "string") setDispId(data.dispute_id);
      if (typeof data.event_id === "string") setDispRaisedEventId(data.event_id);
    } catch (err) {
      setDispErr(err instanceof Error ? err.message : "Dispute submission failed.");
    }
  };

  const handleResolveDispute = async () => {
    setDispErr(null);
    try {
      const { ok, status, data } = await postDeptJson("/api/rev/dept/disputes/resolve", {
        record_ref: dispRef.trim(),
        dispute_id: dispId.trim(),
        dispute_event_id: dispRaisedEventId.trim(),
        outcome_code: "REJECTED_VALID",
        sync_submit: true,
      });
      if (!ok) throw new Error(`HTTP ${status}: ${String(data.error_code ?? JSON.stringify(data))}`);
      setDispOut(JSON.stringify(data, null, 2));
      setRevRoles(Array.isArray(data.roles_signed) ? data.roles_signed.map(String) : ["reviewer", "approver"]);
    } catch (err) {
      setDispErr(err instanceof Error ? err.message : "Dispute resolution failed.");
    }
  };

  // --- RTI Actions ---
  const runRtiAction = async (path: string, body: Record<string, unknown>, isInit = false) => {
    setRtiBusy(true);
    setRtiErr(null);
    try {
      const { ok, status, data } = await postDeptJson(`/api/rti${path}`, { ...body, sync_submit: true });
      if (!ok) throw new Error(`HTTP ${status}: ${String(data.error_code ?? "")} ${String(data.message ?? "")}`.trim());
      const rRef = typeof data.record_ref === "string" ? data.record_ref : rtiRef;
      const eId = typeof data.event_id === "string" ? data.event_id : "";
      if (rRef) {
        setRtiRef(rRef);
        setLookupRef(rRef);
        setLookupSourceDept("rti");
      }
      if (eId) {
        setRtiLastEventId(eId);
        setLookupEventId(eId);
      }
      const step: TimelineStep = {
        event_type: String(data.event_type ?? path),
        event_id: eId,
        status: String(data.workflow_status ?? "Accepted"),
        http_status: status,
      };
      setRtiTimeline((prev) => (isInit ? [step] : [...prev, step]));
      if (eId && isInit) {
        const pRes = await fetch(`/api/btl/v1/proofs/${encodeURIComponent(eId)}`);
        if (pRes.ok) {
          setRtiPublicProofText(JSON.stringify(await pRes.json(), null, 2));
        } else {
          setRtiPublicProofText(`Event ${eId} queued/accepted — pending witnessed checkpoint.`);
        }
      }
    } catch (err) {
      setRtiErr(err instanceof Error ? err.message : "RTI action failed.");
    } finally {
      setRtiBusy(false);
    }
  };

  // --- Land Actions ---
  const runLandAction = async (path: string, body: Record<string, unknown>, isInit = false) => {
    setLandBusy(true);
    setLandErr(null);
    setLandNegResult(null);
    try {
      const { ok, status, data } = await postDeptJson(`/api/land${path}`, { ...body, sync_submit: true });
      if (!ok) {
        throw new Error(`HTTP ${status}: ${String(data.error_code ?? "")} ${String(data.message ?? "")}`.trim());
      }
      const rRef = typeof data.record_ref === "string" ? data.record_ref : landRef;
      const eId = typeof data.event_id === "string" ? data.event_id : "";
      const wfStatus = String(data.workflow_status ?? "Accepted");
      if (rRef) {
        setLandRef(rRef);
        setLookupRef(rRef);
        setLookupSourceDept("land");
      }
      if (eId) setLookupEventId(eId);
      setLandStage(wfStatus);
      const step: TimelineStep = {
        event_type: String(data.event_type ?? path),
        event_id: eId,
        status: wfStatus,
        roles_signed: Array.isArray(data.roles_signed) ? data.roles_signed.map(String) : undefined,
        http_status: status,
      };
      setLandTimeline((prev) => (isInit ? [step] : [...prev, step]));
    } catch (err) {
      setLandErr(err instanceof Error ? err.message : "Land action failed.");
    } finally {
      setLandBusy(false);
    }
  };

  const handleTryCertifyBeforeNotice = async () => {
    setLandBusy(true);
    setLandErr(null);
    setLandNegResult(null);
    try {
      let targetRef = landRef;
      if (!targetRef || landStage === "Notice Served" || landStage === "Mutation Certified" || landStage === "RoR Updated") {
        const reg = await postDeptJson("/api/land/dept/land/register", {
          mock_inbox_handle: landHandle,
          parcel_raw: `DEMO-EARLY-${Date.now().toString(36)}`,
          sro_code: "SRO_MH_01",
          sync_submit: true,
        });
        if (!reg.ok || typeof reg.data.record_ref !== "string") {
          throw new Error(`Setup failed: HTTP ${reg.status}`);
        }
        targetRef = reg.data.record_ref;
        await postDeptJson("/api/land/dept/land/initiate", {
          record_ref: targetRef,
          tehsil_code: "TEH_MH_01",
          sync_submit: true,
        });
        setLandRef(targetRef);
        setLandStage("Mutation Initiated");
      }
      const res = await postDeptJson("/api/land/dept/land/certify", {
        record_ref: targetRef,
        sync_submit: true,
      });
      setLandNegResult({
        status: res.status,
        error_code: String(res.data.error_code ?? "CONFLICT"),
        message: String(res.data.message ?? "Rejected by TB-2 lifecycle rules."),
        label: "Try Certifying Before Notice",
      });
    } catch (err) {
      setLandErr(err instanceof Error ? err.message : "Negative precondition check failed.");
    } finally {
      setLandBusy(false);
    }
  };

  const handleTryDuplicateParcel = async () => {
    setLandBusy(true);
    setLandErr(null);
    setLandNegResult(null);
    try {
      const dupParcel = "DEMO-SURVEY-101/A";
      const reg = await postDeptJson("/api/land/dept/land/register", {
        mock_inbox_handle: `${landHandle}-dup`,
        parcel_raw: dupParcel,
        sro_code: "SRO_MH_01",
        sync_submit: true,
      });
      if (!reg.ok || typeof reg.data.record_ref !== "string") {
        throw new Error(`Setup failed: HTTP ${reg.status}`);
      }
      const dRef = reg.data.record_ref;
      for (const [ep, payload] of [
        ["/api/land/dept/land/initiate", { record_ref: dRef, tehsil_code: "TEH_MH_01", sync_submit: true }],
        ["/api/land/dept/land/notice/issue", { record_ref: dRef, sync_submit: true }],
        ["/api/land/dept/land/notice/serve", { record_ref: dRef, sync_submit: true }],
        ["/api/land/dept/land/certify", { record_ref: dRef, sync_submit: true }],
      ] as [string, Record<string, unknown>][]) {
        const stepRes = await postDeptJson(ep, payload);
        if (!stepRes.ok) throw new Error(`Step ${ep} failed: HTTP ${stepRes.status}`);
      }
      const rorRes = await postDeptJson("/api/land/dept/land/ror", {
        record_ref: dRef,
        parcel_raw: dupParcel,
        sync_submit: true,
      });
      setLandNegResult({
        status: rorRes.status,
        error_code: String(rorRes.data.error_code ?? "DUPLICATE_UNIQUENESS_TAG"),
        message: String(rorRes.data.message ?? "Active HMAC parcel tag already exists."),
        label: "Try Duplicate Active Parcel",
      });
    } catch (err) {
      setLandErr(err instanceof Error ? err.message : "Duplicate parcel check failed.");
    } finally {
      setLandBusy(false);
    }
  };

  const handleCopyTab = async (tab: LookupTab) => {
    const content = tabStates[tab].out;
    if (!content || typeof navigator === "undefined" || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(content);
      setCopiedTab(tab);
      window.setTimeout(() => setCopiedTab(null), 1800);
    } catch {
      // ignore clipboard error
    }
  };

  const badgeTone = (status: string) =>
    status === "Ready" ? "bg-[#E6F4F0] text-[#0B5D48]" : "bg-[#FEF3C7] text-[#92400E]";

  const readyCount = health
    ? [health.btl, health.rev, health.rti, health.land].filter((v) => v === "Ready").length
    : null;

  const showRevenue = filter === "all" || filter === "revenue";
  const showRti = filter === "all" || filter === "rti";
  const showLand = filter === "all" || filter === "land";
  const showLookup = true;
  const activeTabState = tabStates[lookupTab];
  const currentLandIdx = landStage ? LAND_STAGES.indexOf(landStage as (typeof LAND_STAGES)[number]) : -1;

  return (
    <div className="w-full">
      {/* Compact Civic Navy Header Banner */}
      <section className="btl-hero-surface border-b-2 border-[#0A1D30]">
        <div aria-hidden="true" className="btl-hero-grid pointer-events-none absolute inset-0" />
        <div className="relative mx-auto max-w-6xl px-4 py-10 md:py-12">
          <div className="flex flex-wrap items-end justify-between gap-6">
            <div>
              <h1 className="text-[28px] font-bold tracking-[-0.025em] text-white md:text-[36px]">
                {t.manageTitle}
              </h1>
              <p className="mt-2 max-w-2xl text-sm leading-relaxed text-slate-200 md:text-base">
                {t.manageSubtitle}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs font-semibold">
              <span className={`rounded-full border px-3 py-1.5 ${revRef ? "border-emerald-300/50 bg-[#0E7A5F] text-white" : "border-white/25 bg-white/10 text-white"}`}>
                {revRef ? "✓ " : ""}{t.step1Issue}
              </span>
              <span aria-hidden="true" className="text-slate-300">→</span>
              <span className={`rounded-full border px-3 py-1.5 ${tabStates.bundle.isBundle ? "border-emerald-300/50 bg-[#0E7A5F] text-white" : "border-white/25 bg-white/10 text-slate-100"}`}>
                {tabStates.bundle.isBundle ? "✓ " : ""}{t.step2Proof}
              </span>
              <span aria-hidden="true" className="text-slate-300">→</span>
              <span className="rounded-full border border-white/25 bg-white/10 px-3 py-1.5 text-slate-100">
                {t.step3Verify}
              </span>
            </div>
          </div>
        </div>
      </section>

      <div className="mx-auto max-w-6xl space-y-6 px-4 py-8 md:py-10">
        {/* Department Filter Pills + Service Health */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-2" role="group" aria-label="Department filter">
            {(
              [
                { id: "all", label: t.filterAll },
                { id: "revenue", label: t.boundaryDeptTags[0] },
                { id: "rti", label: t.boundaryDeptTags[1] },
                { id: "land", label: t.boundaryDeptTags[2] },
                { id: "lookup", label: t.filterLookup },
              ] as { id: FilterKey; label: string }[]
            ).map((item) => {
              const active = filter === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setFilter(item.id)}
                  className={`focus-ring btl-btn-tactile rounded-full border px-3.5 py-1.5 text-xs font-semibold ${
                    active
                      ? "border-[#0F2942] bg-[#0F2942] text-white shadow-xs"
                      : "border-[#D6E0EB] bg-white text-[#334E68] hover:border-[#0F2942]"
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={() => void checkHealth()}
            disabled={healthLoading}
            className="focus-ring btl-btn-tactile inline-flex h-9 items-center gap-2 rounded-lg border border-[#B6C6D8] bg-white px-3.5 text-xs font-semibold text-[#0F2942] hover:border-[#0F2942] disabled:opacity-60"
          >
            <span>{healthLoading ? t.checkingServiceHealth : t.checkServiceHealth}</span>
            {readyCount !== null && (
              <span className={`rounded-full px-2 py-0.5 text-[11px] font-bold ${readyCount === 4 ? "bg-[#E6F4F0] text-[#0B5D48]" : "bg-[#FEF3C7] text-[#92400E]"}`}>
                {t.serviceHealthReadyCount(readyCount)}
              </span>
            )}
          </button>
        </div>

        {/* Collapsible Service Health Panel (zero internal port numbers) */}
        <div className="btl-card overflow-hidden">
          <button
            type="button"
            aria-expanded={healthOpen}
            onClick={() => setHealthOpen((prev) => !prev)}
            className="focus-ring flex w-full items-center justify-between px-5 py-3 text-left text-xs font-semibold text-[#0F2942] hover:bg-[#F7F9FC]"
          >
            <span className="flex items-center gap-2">
              {t.serviceHealth}
              <span className="font-normal text-[#4A6178]">
                {readyCount !== null ? t.serviceHealthReadyCount(readyCount) : t.serviceHealthNotChecked}
              </span>
            </span>
            <span className="font-mono text-[11px] text-[#4A6178]">
              {healthOpen ? t.hideLabel : t.showLabel}
            </span>
          </button>
          {healthOpen && (
            <div className="btl-menu-drop border-t border-[#D6E0EB] bg-[#F7F9FC] px-5 py-4">
              {!isOnline && (
                <p className="mb-3 rounded-lg bg-[#FEF3C7] px-3 py-2 text-xs text-[#92400E]">
                  {t.serviceOfflineWarn}
                </p>
              )}
              {health ? (
                <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
                  {[
                    { label: t.svcCoreLog, detail: "/api/btl", val: health.btl },
                    { label: t.svcRevenue, detail: "/api/rev", val: health.rev },
                    { label: t.svcRti, detail: "/api/rti", val: health.rti },
                    { label: t.svcLand, detail: "/api/land", val: health.land },
                  ].map((s) => (
                    <div
                      key={s.label}
                      title={s.detail}
                      className="flex items-center justify-between rounded-xl border border-[#D6E0EB] bg-white px-3.5 py-2.5 text-xs shadow-xs"
                    >
                      <span className="font-semibold text-[#0F2942]">{s.label}</span>
                      <span className={`rounded-full px-2.5 py-0.5 font-semibold ${badgeTone(s.val)}`}>
                        {s.val}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-[#4A6178]">{t.serviceHealthHint}</p>
              )}
            </div>
          )}
        </div>

        {/* 1. MH Revenue — Full Linked Lifecycle + Dual-Sign Handoff + Dispute & Resolve */}
        {showRevenue && (
          <section
            ref={revenueRef}
            className="btl-card border-t-4 border-t-[#0E7A5F] p-6"
          >
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#D6E0EB] pb-4">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-lg font-bold text-[#0F2942]">{t.issueSectionTitle}</h2>
                  <span className="rounded-full bg-[#EEF3F9] px-2.5 py-0.5 text-[11px] font-medium text-[#334E68]">
                    Aaple Sarkar — workflow-inspired synthetic model
                  </span>
                </div>
                <p className="mt-1 text-sm text-[#4A6178]">{t.issueSectionSub}</p>
              </div>
              <DualSignBadge roles={revRoles} />
            </div>

            <div className="mt-5 grid gap-5 lg:grid-cols-2">
              <div className="space-y-4 rounded-xl border border-[#D6E0EB] bg-[#F7F9FC] p-5">
                <h3 className="text-sm font-bold text-[#0F2942]">{t.newCertHeading}</h3>
                <div className="grid gap-3 sm:grid-cols-2">
                  <label htmlFor="rev-record-type" className="text-xs font-medium text-[#334E68]">
                    {t.labelRecordType}
                    <select
                      id="rev-record-type"
                      name="rev_record_type"
                      value={recordType}
                      onChange={(e) => setRecordType(e.target.value)}
                      className="focus-ring mt-1 w-full rounded-lg border border-[#B6C6D8] bg-white px-2.5 py-2 text-xs text-[#0F2942]"
                    >
                      <option value="income_certificate">{t.optIncome}</option>
                      <option value="domicile_certificate">{t.optDomicile}</option>
                      <option value="caste_certificate">{t.optCaste}</option>
                    </select>
                  </label>
                  <label htmlFor="rev-sub-class" className="text-xs font-medium text-[#334E68]">
                    {t.labelTiming}
                    <select
                      id="rev-sub-class"
                      name="rev_sub_class"
                      value={subClass}
                      onChange={(e) => setSubClass(e.target.value)}
                      className="focus-ring mt-1 w-full rounded-lg border border-[#B6C6D8] bg-white px-2.5 py-2 text-xs text-[#0F2942]"
                    >
                      <option value="NORMAL">{t.optNormal}</option>
                      <option value="LATE_SUBMISSION">{t.optLate}</option>
                      <option value="BACKFILL">{t.optBackfill}</option>
                    </select>
                  </label>
                  <label htmlFor="rev-inbox-handle" className="text-xs font-medium text-[#334E68]">
                    {t.labelInboxHandle}
                    <input
                      id="rev-inbox-handle"
                      name="rev_inbox_handle"
                      value={inboxHandle}
                      onChange={(e) => setInboxHandle(e.target.value)}
                      className="focus-ring mt-1 w-full rounded-lg border border-[#B6C6D8] bg-white px-2.5 py-2 font-mono text-xs text-[#0F2942]"
                    />
                  </label>
                  <label htmlFor="rev-synth-band" className="text-xs font-medium text-[#334E68]">
                    {t.labelSynthBand}
                    <input
                      id="rev-synth-band"
                      name="rev_synth_band"
                      value={band}
                      onChange={(e) => setBand(e.target.value)}
                      className="focus-ring mt-1 w-full rounded-lg border border-[#B6C6D8] bg-white px-2.5 py-2 font-mono text-xs text-[#0F2942]"
                    />
                  </label>
                </div>

                <div className="flex flex-wrap gap-2 pt-1">
                  <button
                    type="button"
                    disabled={revBusy}
                    onClick={() =>
                      void runRevAction(
                        "/api/rev/dept/records/issue",
                        {
                          record_type: recordType,
                          mock_inbox_handle: inboxHandle,
                          synthetic_claims: { band, cohort: 42 },
                          submission_class: subClass,
                        },
                        true
                      )
                    }
                    className="focus-ring btl-btn-primary inline-flex h-9 items-center rounded-lg bg-[#0E7A5F] px-3.5 text-xs font-semibold text-white hover:bg-[#0B5D48] disabled:opacity-50"
                  >
                    Issue (v1)
                  </button>
                  <button
                    type="button"
                    disabled={revBusy || !revRef}
                    onClick={() =>
                      void runRevAction("/api/rev/dept/records/correct", {
                        record_ref: revRef,
                        synthetic_claims: { band: `${band}_CORR`, cohort: 43 },
                        correction_reason_code: "CLERICAL_ERROR",
                      })
                    }
                    className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#0F2942] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9] disabled:opacity-45"
                  >
                    Correct (v2)
                  </button>
                  <button
                    type="button"
                    disabled={revBusy || !revRef}
                    onClick={() =>
                      void runRevAction("/api/rev/dept/records/revoke", {
                        record_ref: revRef,
                        revocation_reason_code: "ISSUED_IN_ERROR",
                        effective_date: new Date().toISOString().slice(0, 10),
                      })
                    }
                    className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B91C1C]/40 bg-[#FEE2E2] px-3 text-xs font-semibold text-[#991B1B] hover:bg-[#FECACA] disabled:opacity-45"
                  >
                    Revoke
                  </button>
                  <button
                    type="button"
                    disabled={revBusy || !revRef}
                    onClick={() =>
                      void runRevAction("/api/rev/dept/records/reinstate", {
                        record_ref: revRef,
                        reinstatement_reason_code: "APPEAL_ALLOWED",
                        order_ref: "SYNTH-ORDER-LIVE",
                      })
                    }
                    className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B45309]/40 bg-[#FEF3C7] px-3 text-xs font-semibold text-[#92400E] hover:bg-[#FDE68A] disabled:opacity-45"
                  >
                    Reinstate
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleLoadInbox()}
                    className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B6C6D8] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9]"
                  >
                    {t.btnOpenInbox}
                  </button>
                </div>

                {revTimeline.length > 0 && (
                  <div className="rounded-lg border border-[#D6E0EB] bg-white p-3 text-xs">
                    <div className="mb-1.5 font-bold text-[#0F2942]">
                      Linked Lineage (<span className="font-mono font-normal">{revRef}</span>)
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {revTimeline.map((s, i) => (
                        <React.Fragment key={`${s.event_id}-${i}`}>
                          <span
                            className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                              s.status === "Revoked"
                                ? "bg-[#FEE2E2] text-[#991B1B]"
                                : s.status === "Reinstated"
                                  ? "bg-[#FEF3C7] text-[#92400E]"
                                  : "bg-[#E6F4F0] text-[#0B5D48]"
                            }`}
                          >
                            {s.status}
                          </span>
                          {i < revTimeline.length - 1 && <span aria-hidden="true">→</span>}
                        </React.Fragment>
                      ))}
                    </div>
                    {revEventId && (
                      <button
                        type="button"
                        onClick={() => void fetchHistory(revRef)}
                        className="mt-2 text-[11px] font-semibold text-[#0E7A5F] hover:underline"
                      >
                        Inspect full TB-2 lineage →
                      </button>
                    )}
                  </div>
                )}

                {revErr && (
                  <p role="alert" className="rounded-lg bg-[#FEE2E2] px-3 py-2 text-xs text-[#991B1B]">
                    {revErr}
                  </p>
                )}
                {revLastOut && (
                  <div className="btl-reveal rounded-lg border border-[#0E7A5F]/30 bg-white">
                    <button
                      type="button"
                      aria-expanded={revJsonOpen}
                      onClick={() => setRevJsonOpen((prev) => !prev)}
                      className="focus-ring flex w-full items-center justify-between px-3 py-2 text-left text-xs font-semibold text-[#0B5D48]"
                    >
                      <span>{t.issuedSuccessToggle}</span>
                      <span className="font-mono text-[11px]">
                        {revJsonOpen ? t.hideLabel : t.showLabel}
                      </span>
                    </button>
                    {revJsonOpen && (
                      <pre className="max-h-36 overflow-auto border-t border-[#D6E0EB] p-2.5 font-mono text-[11px] text-[#0F2942]">
                        {revLastOut}
                      </pre>
                    )}
                  </div>
                )}
              </div>

              <form
                onSubmit={(e) => void handleDispute(e)}
                className="space-y-3.5 rounded-xl border border-[#D6E0EB] bg-[#F7F9FC] p-5"
              >
                <h3 className="text-sm font-bold text-[#0F2942]">{t.disputeHeading}</h3>
                <p className="text-[11px] text-[#4A6178]">
                  Bound to the record&apos;s ephemeral <code className="font-mono">holder_pubkey_sha256</code>.
                  Displays beside the record without mutating record state.
                </p>
                <label htmlFor="disp-record-ref" className="block text-xs font-medium text-[#334E68]">
                  {t.labelRecordRef}
                  <input
                    id="disp-record-ref"
                    name="disp_record_ref"
                    value={dispRef}
                    onChange={(e) => setDispRef(e.target.value)}
                    placeholder="urn:btl:cert:..."
                    className="focus-ring mt-1 w-full rounded-lg border border-[#B6C6D8] bg-white px-2.5 py-2 font-mono text-xs text-[#0F2942]"
                  />
                </label>
                <label htmlFor="disp-target-event" className="block text-xs font-medium text-[#334E68]">
                  {t.labelTargetEvent}
                  <input
                    id="disp-target-event"
                    name="disp_target_event"
                    value={dispEventId}
                    onChange={(e) => setDispEventId(e.target.value)}
                    placeholder="evt-..."
                    className="focus-ring mt-1 w-full rounded-lg border border-[#B6C6D8] bg-white px-2.5 py-2 font-mono text-xs text-[#0F2942]"
                  />
                </label>
                <label htmlFor="disp-reason-code" className="block text-xs font-medium text-[#334E68]">
                  {t.labelReasonCode}
                  <select
                    id="disp-reason-code"
                    name="disp_reason_code"
                    value={dispReason}
                    onChange={(e) => setDispReason(e.target.value)}
                    className="focus-ring mt-1 w-full rounded-lg border border-[#B6C6D8] bg-white px-2.5 py-2 text-xs text-[#0F2942]"
                  >
                    <option value="FACTUAL_ERROR">{t.reasonFactual}</option>
                    <option value="UNAUTHORIZED_ISSUE">{t.reasonUnauthorized}</option>
                    <option value="ALTERED_CONTENT">{t.disputeReasonAltered}</option>
                    <option value="MISSING_RECORD">{t.disputeReasonMissing}</option>
                    <option value="DUPLICATE_ISSUE">{t.reasonDuplicate}</option>
                    <option value="PROCEDURAL_LAPSE">{t.reasonProcedural}</option>
                  </select>
                </label>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="submit"
                    disabled={!dispRef.trim() || !dispEventId.trim()}
                    className="focus-ring btl-btn-primary inline-flex h-9 items-center rounded-lg bg-[#B45309] px-3.5 text-xs font-semibold text-white hover:bg-[#92400E] disabled:opacity-50"
                  >
                    {t.btnSubmitDispute}
                  </button>
                  <button
                    type="button"
                    disabled={!dispId || !dispRaisedEventId}
                    onClick={() => void handleResolveDispute()}
                    className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#0F2942] bg-white px-3.5 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9] disabled:opacity-45"
                  >
                    Resolve Dispute (2-key)
                  </button>
                </div>
                {dispErr && (
                  <p role="alert" className="rounded-lg bg-[#FEE2E2] px-3 py-2 text-xs text-[#991B1B]">
                    {dispErr}
                  </p>
                )}
                {dispOut && (
                  <pre className="btl-reveal max-h-28 overflow-auto rounded-lg border border-[#D6E0EB] bg-white p-2.5 font-mono text-[11px] text-[#0F2942]">
                    {dispOut}
                  </pre>
                )}
              </form>
            </div>

            {inboxErr && (
              <p role="alert" className="mt-4 rounded-lg bg-[#FEE2E2] px-3 py-2 text-xs text-[#991B1B]">
                {inboxErr}
              </p>
            )}
            {inboxMsgs && (
              <div className="btl-reveal mt-5 rounded-xl border border-[#D6E0EB] bg-[#F7F9FC] p-4">
                <h3 className="mb-2 text-xs font-bold text-[#0F2942]">
                  {t.inboxHeading(inboxHandle, inboxMsgs.length)}
                </h3>
                {inboxMsgs.length === 0 ? (
                  <p className="text-xs text-[#4A6178]">{t.inboxEmpty}</p>
                ) : (
                  <ul className="space-y-2 text-xs">
                    {inboxMsgs.map((m) => (
                      <li
                        key={m.msg_id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#D6E0EB] bg-white px-3.5 py-2.5"
                      >
                        <span>
                          <strong className="font-mono text-[#0F2942]">{m.event_type}</strong> —{" "}
                          <span className="text-[#334E68]">{m.summary}</span>
                        </span>
                        <span className="font-mono text-[#4A6178]">{m.created_at_utc}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </section>
        )}

        {/* 2. RTI Online MH v2.0-style — Full Live Workflow + Zero-Text Privacy Proof */}
        {showRti && (
          <section ref={rtiRefEl} className="btl-card border-t-4 border-t-[#B45309] p-6">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#D6E0EB] pb-4">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-lg font-bold text-[#0F2942]">{t.rtiOverviewTitle}</h2>
                  <span className="rounded-full bg-[#FEF3C7] px-2.5 py-0.5 text-[11px] font-medium text-[#92400E]">
                    RTI Online MH v2.0 — workflow-inspired synthetic model
                  </span>
                </div>
                <p className="mt-1 text-sm text-[#4A6178]">
                  {t.rtiOverviewBody} <strong className="text-[#0F2942]">{t.rtiOverviewStrong}</strong>.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void fetchHistory("urn:btl:seed:rti-03")}
                className="focus-ring btl-btn-tactile inline-flex h-9 shrink-0 items-center rounded-lg border border-[#B45309]/40 bg-[#FEF3C7] px-3.5 text-xs font-semibold text-[#92400E] hover:bg-[#FDE68A]"
              >
                Inspect overdue urn:btl:seed:rti-03
              </button>
            </div>

            <div className="mt-5 grid gap-4 md:grid-cols-3">
              <label htmlFor="rti-inbox-handle" className="text-xs font-medium text-[#334E68]">
                Citizen Inbox Handle
                <input
                  id="rti-inbox-handle"
                  name="rti_inbox_handle"
                  value={rtiHandle}
                  onChange={(e) => setRtiHandle(e.target.value)}
                  className="focus-ring mt-1 w-full rounded-lg border border-[#B6C6D8] bg-[#F7F9FC] px-2.5 py-2 font-mono text-xs text-[#0F2942]"
                />
              </label>
              <label htmlFor="rti-request-text" className="text-xs font-medium text-[#334E68]">
                Local Request Text (stays in TB-1)
                <input
                  id="rti-request-text"
                  name="rti_request_text"
                  value={rtiRequestText}
                  onChange={(e) => setRtiRequestText(e.target.value)}
                  className="focus-ring mt-1 w-full rounded-lg border border-[#B6C6D8] bg-[#F7F9FC] px-2.5 py-2 font-mono text-xs text-[#0F2942]"
                />
              </label>
              <label htmlFor="rti-reply-text" className="text-xs font-medium text-[#334E68]">
                Local Reply Text (stays in TB-1)
                <input
                  id="rti-reply-text"
                  name="rti_reply_text"
                  value={rtiReplyText}
                  onChange={(e) => setRtiReplyText(e.target.value)}
                  className="focus-ring mt-1 w-full rounded-lg border border-[#B6C6D8] bg-[#F7F9FC] px-2.5 py-2 font-mono text-xs text-[#0F2942]"
                />
              </label>
            </div>

            <div className="mt-4 flex flex-wrap gap-2">
              <button
                type="button"
                disabled={rtiBusy}
                onClick={() =>
                  void runRtiAction(
                    "/dept/rti/receive",
                    {
                      mock_inbox_handle: rtiHandle,
                      office_code: "RTI_MH_01",
                      synthetic_body: { synthetic_text: rtiRequestText },
                    },
                    true
                  )
                }
                className="focus-ring btl-btn-primary inline-flex h-9 items-center rounded-lg bg-[#B45309] px-3.5 text-xs font-semibold text-white hover:bg-[#92400E] disabled:opacity-50"
              >
                Receive Application
              </button>
              <button
                type="button"
                disabled={rtiBusy || !rtiRef}
                onClick={() =>
                  void runRtiAction("/dept/rti/assign", {
                    record_ref: rtiRef,
                    cpio_office_code: "CPIO_MH_01",
                  })
                }
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B6C6D8] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9] disabled:opacity-45"
              >
                Assign CPIO
              </button>
              <button
                type="button"
                disabled={rtiBusy || !rtiRef}
                onClick={() =>
                  void runRtiAction("/dept/rti/transfer", {
                    record_ref: rtiRef,
                    target_authority_code: "DEPT_MH_02",
                  })
                }
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B6C6D8] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9] disabled:opacity-45"
              >
                Transfer
              </button>
              <button
                type="button"
                disabled={rtiBusy || !rtiRef}
                onClick={() =>
                  void runRtiAction("/dept/rti/respond", {
                    record_ref: rtiRef,
                    synthetic_reply: { synthetic_text: rtiReplyText },
                  })
                }
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#0E7A5F]/40 bg-[#E6F4F0] px-3 text-xs font-semibold text-[#0B5D48] hover:bg-[#D1EBE3] disabled:opacity-45"
              >
                Issue Response (2-key)
              </button>
              <button
                type="button"
                disabled={rtiBusy || !rtiRef}
                onClick={() =>
                  void runRtiAction("/dept/rti/supplement", {
                    record_ref: rtiRef,
                    response_version: 2,
                    synthetic_reply: { synthetic_text: `${rtiReplyText}_SUPP` },
                  })
                }
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B6C6D8] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9] disabled:opacity-45"
              >
                Supplement
              </button>
              <button
                type="button"
                disabled={rtiBusy || !rtiRef}
                onClick={() =>
                  void runRtiAction("/dept/rti/appeal", {
                    record_ref: rtiRef,
                    appeal_basis_code: "RESPONSE",
                  })
                }
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B6C6D8] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9] disabled:opacity-45"
              >
                Appeal
              </button>
              <button
                type="button"
                disabled={rtiBusy || !rtiRef}
                onClick={() =>
                  void runRtiAction("/dept/rti/appeal/decide", {
                    record_ref: rtiRef,
                    outcome_code: "ALLOWED",
                  })
                }
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#0F2942] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9] disabled:opacity-45"
              >
                Decide Appeal (2-key)
              </button>
              {rtiLastEventId && (
                <button
                  type="button"
                  onClick={() => void fetchBundle(rtiLastEventId, "rti")}
                  className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#0E7A5F] bg-white px-3 text-xs font-semibold text-[#0B5D48] hover:bg-[#E6F4F0]"
                >
                  Verify RTI Bundle Offline →
                </button>
              )}
            </div>

            {rtiTimeline.length > 0 && (
              <div className="mt-4 rounded-xl border border-[#D6E0EB] bg-[#F7F9FC] p-4 text-xs">
                <div className="font-bold text-[#0F2942]">
                  Active RTI Case: <span className="font-mono font-normal">{rtiRef}</span>
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-1.5">
                  {rtiTimeline.map((s, i) => (
                    <React.Fragment key={`${s.event_id}-${i}`}>
                      <span className="rounded-full bg-[#FEF3C7] px-2.5 py-0.5 text-[11px] font-semibold text-[#92400E]">
                        {s.status}
                      </span>
                      {i < rtiTimeline.length - 1 && <span aria-hidden="true">→</span>}
                    </React.Fragment>
                  ))}
                </div>
                {rtiPublicProofText && (
                  <p className="mt-2.5 rounded-lg border border-[#0E7A5F]/25 bg-[#E6F4F0]/55 px-3 py-2 text-[11px] text-[#0B5D48]">
                    <strong>Zero-Text Check:</strong> Local text{" "}
                    <code className="font-mono">{rtiRequestText}</code> appears in TB-2 public proof?{" "}
                    <strong>
                      {rtiPublicProofText.includes(rtiRequestText) ? "YES (error)" : "NO — commitment hash only ✓"}
                    </strong>
                  </p>
                )}
              </div>
            )}
            {rtiErr && (
              <p role="alert" className="mt-3 rounded-lg bg-[#FEE2E2] px-3 py-2 text-xs text-[#991B1B]">
                {rtiErr}
              </p>
            )}
          </section>
        )}

        {/* 3. Mahabhumi e-Ferfar-style — Multi-Authority Stepper + Real HTTP 409 Demos */}
        {showLand && (
          <section ref={landRefEl} className="btl-card border-t-4 border-t-[#0F2942] p-6">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#D6E0EB] pb-4">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-lg font-bold text-[#0F2942]">{t.landOverviewTitle}</h2>
                  <span className="rounded-full bg-[#E6EDF5] px-2.5 py-0.5 text-[11px] font-medium text-[#0F2942]">
                    Mahabhumi e-Ferfar — workflow-inspired synthetic model
                  </span>
                </div>
                <p className="mt-1 text-sm text-[#4A6178]">{t.landOverviewBody}</p>
              </div>
              <DualSignBadge roles={landTimeline[landTimeline.length - 1]?.roles_signed} />
            </div>

            {/* Visual Multi-Authority Hand-off Stepper (no dangling arrows on mobile wrap) */}
            <div
              aria-label="Land mutation hand-off stepper"
              className="mt-4 flex flex-wrap items-center gap-2 rounded-xl border border-[#D6E0EB] bg-[#F7F9FC] p-3.5 text-xs font-semibold"
            >
              {LAND_STAGES.map((stage, idx) => {
                const done = currentLandIdx >= idx;
                return (
                  <span key={stage} className="inline-flex items-center gap-1.5 whitespace-nowrap">
                    <span
                      className={`rounded-full border px-3 py-1 ${
                        done
                          ? "border-[#0E7A5F]/40 bg-[#0E7A5F] text-white"
                          : "border-[#D6E0EB] bg-white text-[#4A6178]"
                      }`}
                    >
                      {done ? "✓ " : ""}
                      {stage === "Mutation Initiated"
                        ? "Initiated"
                        : stage === "Mutation Certified"
                          ? "Certified"
                          : stage}
                    </span>
                    {idx < LAND_STAGES.length - 1 && (
                      <span aria-hidden="true" className="hidden text-[#94A3B8] sm:inline">→</span>
                    )}
                  </span>
                );
              })}
            </div>

            <div className="mt-4 grid gap-3 sm:grid-cols-2">
              <label htmlFor="land-inbox-handle" className="text-xs font-medium text-[#334E68]">
                Citizen Inbox Handle
                <input
                  id="land-inbox-handle"
                  name="land_inbox_handle"
                  value={landHandle}
                  onChange={(e) => setLandHandle(e.target.value)}
                  className="focus-ring mt-1 w-full rounded-lg border border-[#B6C6D8] bg-[#F7F9FC] px-2.5 py-2 font-mono text-xs text-[#0F2942]"
                />
              </label>
              <label htmlFor="land-parcel-raw" className="text-xs font-medium text-[#334E68]">
                Raw Synthetic Parcel ID (HMAC-hashed before TB-2)
                <input
                  id="land-parcel-raw"
                  name="land_parcel_raw"
                  value={landParcel}
                  onChange={(e) => setLandParcel(e.target.value)}
                  className="focus-ring mt-1 w-full rounded-lg border border-[#B6C6D8] bg-[#F7F9FC] px-2.5 py-2 font-mono text-xs text-[#0F2942]"
                />
              </label>
            </div>

            <div className="mt-4 flex flex-wrap gap-2">
              <button
                type="button"
                disabled={landBusy}
                onClick={() =>
                  void runLandAction(
                    "/dept/land/register",
                    {
                      mock_inbox_handle: landHandle,
                      parcel_raw: landParcel,
                      sro_code: "SRO_MH_01",
                    },
                    true
                  )
                }
                className="focus-ring btl-btn-primary inline-flex h-9 items-center rounded-lg bg-[#0F2942] px-3.5 text-xs font-semibold text-white hover:bg-[#163656] disabled:opacity-50"
              >
                Register Deed
              </button>
              <button
                type="button"
                disabled={landBusy || !landRef}
                onClick={() =>
                  void runLandAction("/dept/land/initiate", {
                    record_ref: landRef,
                    tehsil_code: "TEH_MH_01",
                  })
                }
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B6C6D8] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9] disabled:opacity-45"
              >
                Initiate Mutation
              </button>
              <button
                type="button"
                disabled={landBusy || !landRef}
                onClick={() => void runLandAction("/dept/land/notice/issue", { record_ref: landRef })}
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B6C6D8] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9] disabled:opacity-45"
              >
                Issue Notice
              </button>
              <button
                type="button"
                disabled={landBusy || !landRef}
                onClick={() => void runLandAction("/dept/land/notice/serve", { record_ref: landRef })}
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B6C6D8] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9] disabled:opacity-45"
              >
                Serve Notice
              </button>
              <button
                type="button"
                disabled={landBusy || !landRef}
                onClick={() =>
                  void runLandAction("/dept/land/objection", {
                    record_ref: landRef,
                    objection_class: "BOUNDARY_DISPUTE",
                  })
                }
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B45309]/40 bg-[#FEF3C7] px-3 text-xs font-semibold text-[#92400E] hover:bg-[#FDE68A] disabled:opacity-45"
              >
                Record Objection
              </button>
              <button
                type="button"
                disabled={landBusy || !landRef}
                onClick={() => void runLandAction("/dept/land/certify", { record_ref: landRef })}
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#0E7A5F]/40 bg-[#E6F4F0] px-3 text-xs font-semibold text-[#0B5D48] hover:bg-[#D1EBE3] disabled:opacity-45"
              >
                Certify Mutation (2-key)
              </button>
              <button
                type="button"
                disabled={landBusy || !landRef}
                onClick={() =>
                  void runLandAction("/dept/land/ror", {
                    record_ref: landRef,
                    parcel_raw: landParcel,
                  })
                }
                className="focus-ring btl-btn-primary inline-flex h-9 items-center rounded-lg bg-[#0E7A5F] px-3.5 text-xs font-semibold text-white hover:bg-[#0B5D48] disabled:opacity-45"
              >
                Update RoR (2-key + HMAC)
              </button>
            </div>

            {/* Two Live Negative Precondition Buttons */}
            <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-[#D6E0EB] pt-4">
              <span className="mr-1 text-xs font-semibold text-[#4A6178]">Live Policy Guards:</span>
              <button
                type="button"
                disabled={landBusy}
                onClick={() => void handleTryCertifyBeforeNotice()}
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B91C1C]/40 bg-[#FEE2E2] px-3.5 text-xs font-semibold text-[#991B1B] hover:bg-[#FECACA] disabled:opacity-50"
              >
                Try Certifying Before Notice
              </button>
              <button
                type="button"
                disabled={landBusy}
                onClick={() => void handleTryDuplicateParcel()}
                className="focus-ring btl-btn-tactile inline-flex h-9 items-center rounded-lg border border-[#B91C1C]/40 bg-[#FEE2E2] px-3.5 text-xs font-semibold text-[#991B1B] hover:bg-[#FECACA] disabled:opacity-50"
              >
                Try Duplicate Active Parcel
              </button>
            </div>

            {landRef && (
              <p className="mt-3 text-xs text-[#334E68]">
                Active mutation ref: <code className="font-mono font-semibold text-[#0F2942]">{landRef}</code>
              </p>
            )}

            {landNegResult && (
              <div
                data-testid="land-negative-result"
                role="alert"
                className="btl-reveal mt-3 rounded-xl border border-[#B91C1C]/35 bg-[#FEE2E2]/70 px-4 py-3 text-xs text-[#7F1D1D]"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-[#B91C1C] px-2 py-0.5 font-mono text-[11px] font-bold text-white">
                    HTTP {landNegResult.status}
                  </span>
                  <span className="font-mono font-bold">{landNegResult.error_code}</span>
                  <span className="font-semibold">— {landNegResult.label}</span>
                </div>
                <p className="mt-1">{landNegResult.message}</p>
              </div>
            )}

            {landErr && (
              <p role="alert" className="mt-3 rounded-lg bg-[#FEE2E2] px-3 py-2 text-xs text-[#991B1B]">
                {landErr}
              </p>
            )}
          </section>
        )}

        {/* 4. Lookup Section — 3 Non-Overlapping Tabs with Copy + Download .json */}
        {showLookup && (
          <section ref={lookupSecRef} className="btl-card border-t-4 border-t-[#0F2942] p-6">
            <div className="border-b border-[#D6E0EB] pb-4">
              <h2 className="text-lg font-bold text-[#0F2942]">{t.lookupTitle}</h2>
              <p className="mt-1 text-sm text-[#4A6178]">{t.lookupSub}</p>
            </div>

            <div className="mt-4 grid gap-3 lg:grid-cols-2">
              <div className="flex gap-2">
                <label htmlFor="lookup-record-ref" className="sr-only">
                  Record reference lookup
                </label>
                <input
                  id="lookup-record-ref"
                  name="lookup_record_ref"
                  value={lookupRef}
                  onChange={(e) => setLookupRef(e.target.value)}
                  placeholder="urn:btl:cert:..."
                  aria-label="Record reference lookup"
                  className="focus-ring flex-1 rounded-lg border border-[#B6C6D8] bg-[#F7F9FC] px-3 py-2 font-mono text-xs text-[#0F2942]"
                />
                <button
                  type="button"
                  onClick={() => void fetchHistory(lookupRef)}
                  disabled={!lookupRef.trim()}
                  className="focus-ring btl-btn-primary inline-flex h-10 shrink-0 items-center rounded-lg bg-[#0F2942] px-3.5 text-xs font-semibold text-white hover:bg-[#163656] disabled:opacity-50"
                >
                  {t.btnGetHistory}
                </button>
              </div>
              <div className="flex flex-wrap gap-2 sm:flex-nowrap">
                <label htmlFor="lookup-event-id" className="sr-only">
                  Event ID proof lookup
                </label>
                <input
                  id="lookup-event-id"
                  name="lookup_event_id"
                  value={lookupEventId}
                  onChange={(e) => setLookupEventId(e.target.value)}
                  placeholder="evt-..."
                  aria-label="Event ID proof lookup"
                  className="focus-ring min-w-0 flex-1 rounded-lg border border-[#B6C6D8] bg-[#F7F9FC] px-3 py-2 font-mono text-xs text-[#0F2942]"
                />
                <button
                  type="button"
                  onClick={() => void fetchProof(lookupEventId)}
                  disabled={!lookupEventId.trim()}
                  className="focus-ring btl-btn-tactile inline-flex h-10 shrink-0 items-center rounded-lg border border-[#B6C6D8] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9] disabled:opacity-50"
                >
                  {t.btnGetLogProof}
                </button>
                <button
                  type="button"
                  onClick={() => void fetchBundle(lookupEventId, lookupSourceDept)}
                  disabled={!lookupEventId.trim()}
                  className="focus-ring btl-btn-primary inline-flex h-10 shrink-0 items-center rounded-lg bg-[#0E7A5F] px-3 text-xs font-semibold text-white hover:bg-[#0B5D48] disabled:opacity-50"
                >
                  {t.btnGetProofFile}
                </button>
              </div>
            </div>

            {/* 3 Non-Overlapping Tabs */}
            <div
              role="tablist"
              aria-label="Proof and history lookup tabs"
              className="mt-5 flex flex-wrap gap-1 border-b border-[#D6E0EB]"
            >
              {(
                [
                  { id: "history", label: "Record History" },
                  { id: "proof", label: "Log Proof" },
                  { id: "bundle", label: "Proof File (DM-12)" },
                ] as { id: LookupTab; label: string }[]
              ).map((tab) => {
                const selected = lookupTab === tab.id;
                const hasData = Boolean(tabStates[tab.id].out || tabStates[tab.id].err);
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    onClick={() => setLookupTab(tab.id)}
                    className={`focus-ring -mb-px rounded-t-lg border-x border-t px-4 py-2 text-xs font-semibold transition-colors ${
                      selected
                        ? "border-[#D6E0EB] bg-white text-[#0F2942]"
                        : "border-transparent bg-transparent text-[#4A6178] hover:text-[#0F2942]"
                    }`}
                  >
                    {tab.label}
                    {hasData && (
                      <span
                        aria-hidden="true"
                        className="ml-1.5 inline-block h-1.5 w-1.5 rounded-full bg-[#0E7A5F]"
                      />
                    )}
                  </button>
                );
              })}
            </div>

            <div
              role="tabpanel"
              data-testid={`lookup-panel-${lookupTab}`}
              className="rounded-b-xl border-x border-b border-[#D6E0EB] bg-white p-4"
            >
              {activeTabState.loading && (
                <p className="text-xs text-[#4A6178]">Loading from local proxy…</p>
              )}
              {activeTabState.err && (
                <p role="alert" className="rounded-lg bg-[#FEE2E2] px-3 py-2 text-xs text-[#991B1B]">
                  {activeTabState.err}
                </p>
              )}
              {!activeTabState.loading && !activeTabState.err && !activeTabState.out && (
                <p className="text-xs text-[#4A6178]">
                  No data loaded in this tab yet. Enter an ID above or click a workflow action.
                </p>
              )}
              {activeTabState.out && (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void handleCopyTab(lookupTab)}
                      className="focus-ring btl-btn-tactile inline-flex h-8 items-center rounded-lg border border-[#B6C6D8] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9]"
                    >
                      {copiedTab === lookupTab ? t.copiedLabel : t.btnCopyProof}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        downloadJsonFile(
                          activeTabState.out ?? "{}",
                          `btl-${lookupTab}-${(lookupEventId || lookupRef || "export").replace(/[^a-zA-Z0-9._-]/g, "_")}.json`
                        )
                      }
                      className="focus-ring btl-btn-tactile inline-flex h-8 items-center rounded-lg border border-[#B6C6D8] bg-white px-3 text-xs font-semibold text-[#0F2942] hover:bg-[#EEF3F9]"
                    >
                      Download .json
                    </button>
                    {lookupTab === "bundle" && activeTabState.isBundle && onVerifyBundle && (
                      <button
                        type="button"
                        onClick={() => onVerifyBundle(activeTabState.out ?? "")}
                        className="focus-ring btl-btn-primary inline-flex h-8 items-center rounded-lg bg-[#0E7A5F] px-3.5 text-xs font-semibold text-white hover:bg-[#0B5D48]"
                      >
                        {t.btnVerifyNow}
                      </button>
                    )}
                  </div>
                  <pre className="max-h-80 overflow-auto rounded-lg border border-[#D6E0EB] bg-[#F7F9FC] p-3.5 font-mono text-[11px] text-[#0F2942]">
                    {activeTabState.out}
                  </pre>
                </div>
              )}
            </div>
          </section>
        )}
      </div>
    </div>
  );
};

import React, { useCallback, useEffect, useRef, useState } from "react";
import pinnedKeysRaw from "../config/pinnedKeys.json";
import {
  safeParseJson,
  verifyProofBundle,
  type PinnedKeyStore,
  type VerificationResult,
} from "../crypto";
import { useI18n } from "../i18n/I18nContext";
import type { Lang } from "../i18n/translations";
import {
  getGoldenSampleBundle,
  getSingleWitnessBundle,
  getTamperedCommitmentBundle,
  getUnloggedMissingProofBundle,
  GOLDEN_TEST_KEYSTORE,
  GOLDEN_TIMESTAMP_UNIX,
} from "../samples/goldenSamples";
import type { DeptSection } from "./DemoConsoleView";
import { FlowDiagram } from "./FlowDiagram";
import { HeroWalkthrough } from "./HeroWalkthrough";
import { OnlineRefreshPanel } from "./OnlineRefreshPanel";
import { ResultCard } from "./ResultCard";
import { SystemBoundaryDiagram } from "./SystemBoundaryDiagram";

const LIVE_PINNED_KEYS = pinnedKeysRaw as unknown as PinnedKeyStore;

type KeysetMode = "live" | "golden";

interface VerifierViewProps {
  isOnline: boolean;
  referenceNowSec?: number;
  onOpenAboutLimits?: () => void;
  onSelectScenario?: (dept: DeptSection) => void;
  onGoToManage?: () => void;
  onNetworkFailure?: () => void;
  initialBundleJson?: string | null;
  onConsumeInitialBundle?: () => void;
}

const MAX_ATTACHED_DOC_BYTES = 1024 * 1024; // 1 MB local-only safety cap

function readFileAsText(file: File): Promise<string> {
  if (typeof file.text === "function") {
    return file.text();
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(reader.error ?? new Error("Failed to read file text."));
    reader.readAsText(file);
  });
}

function readFileAsBytes(file: File): Promise<Uint8Array> {
  if (typeof file.arrayBuffer === "function") {
    return file.arrayBuffer().then((buf) => new Uint8Array(buf));
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(new Uint8Array(reader.result as ArrayBuffer));
    reader.onerror = () => reject(reader.error ?? new Error("Failed to read file bytes."));
    reader.readAsArrayBuffer(file);
  });
}

export const VerifierView: React.FC<VerifierViewProps> = ({
  isOnline,
  referenceNowSec,
  onOpenAboutLimits,
  onSelectScenario,
  onGoToManage,
  onNetworkFailure,
  initialBundleJson = null,
  onConsumeInitialBundle,
}) => {
  const { lang, setLang, t } = useI18n();
  const [bundleText, setBundleText] = useState("");
  const [keysetMode, setKeysetMode] = useState<KeysetMode>("live");
  const [simulateStale, setSimulateStale] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [result, setResult] = useState<VerificationResult | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const [attachedDoc, setAttachedDoc] = useState<
    Uint8Array | Record<string, unknown> | unknown[] | null
  >(null);
  const [attachedDocName, setAttachedDocName] = useState<string | null>(null);
  const [attachedDocError, setAttachedDocError] = useState<string | null>(null);
  const [focusTicket, setFocusTicket] = useState(0);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const docInputRef = useRef<HTMLInputElement>(null);
  const resultAnchorRef = useRef<HTMLElement>(null);
  const verdictHeadingRef = useRef<HTMLHeadingElement>(null);

  const scenarioCards: {
    id: DeptSection;
    title: string;
    body: string;
    img: string;
    alt: string;
    accentTop: string;
    chipClass: string;
    chipLabel: string;
  }[] = [
    {
      id: "revenue",
      title: t.scenarioRevTitle,
      body: t.scenarioRevBody,
      img: "/assets/revenue-cert.svg",
      alt: t.scenarioRevTitle,
      accentTop: "border-t-[#0E7A5F]",
      chipClass: "bg-[#E6F4F0] text-[#0B5D48]",
      chipLabel: t.boundaryDeptTags[0],
    },
    {
      id: "rti",
      title: t.scenarioRtiTitle,
      body: t.scenarioRtiBody,
      img: "/assets/rti-folder.svg",
      alt: t.scenarioRtiTitle,
      accentTop: "border-t-[#B45309]",
      chipClass: "bg-[#FEF3C7] text-[#92400E]",
      chipLabel: t.boundaryDeptTags[1],
    },
    {
      id: "land",
      title: t.scenarioLandTitle,
      body: t.scenarioLandBody,
      img: "/assets/land-parcel.svg",
      alt: t.scenarioLandTitle,
      accentTop: "border-t-[#0F2942]",
      chipClass: "bg-[#E6EDF5] text-[#0F2942]",
      chipLabel: t.boundaryDeptTags[2],
    },
  ];

  const runVerify = useCallback(
    async (
      text: string,
      mode: KeysetMode,
      staleToggle: boolean,
      docOverride?: Uint8Array | Record<string, unknown> | unknown[] | null,
      requestFocus = false
    ) => {
      if (!text.trim()) {
        setResult(null);
        return;
      }
      setVerifying(true);
      try {
        const pinnedKeys = mode === "golden" ? GOLDEN_TEST_KEYSTORE : LIVE_PINNED_KEYS;
        const usingPinnedClock = referenceNowSec === undefined && mode === "golden";
        const effectiveNow =
          referenceNowSec ??
          (mode === "golden" ? GOLDEN_TIMESTAMP_UNIX + 300 : Math.floor(Date.now() / 1000));
        const effectiveDoc = docOverride === undefined ? attachedDoc : docOverride;

        const res = await verifyProofBundle(text, {
          pinnedKeys,
          nowSec: effectiveNow,
          staleThresholdHours: 24,
          simulateStale: staleToggle,
          isPinnedReferenceClock: usingPinnedClock,
          ...(effectiveDoc !== null ? { recordDoc: effectiveDoc } : {}),
        });
        setResult(res);
        if (requestFocus) {
          setFocusTicket((n) => n + 1);
        }
      } finally {
        setVerifying(false);
      }
    },
    [referenceNowSec, attachedDoc]
  );

  // Auto-scroll and focus the verdict heading cleanly when a user triggers verification
  useEffect(() => {
    if (focusTicket === 0 || !result) return;
    const prefersReduced =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    resultAnchorRef.current?.scrollIntoView?.({
      behavior: prefersReduced ? "auto" : "smooth",
      block: "nearest",
    });
    verdictHeadingRef.current?.focus({ preventScroll: true });
  }, [focusTicket, result]);

  // Auto-verify when handed off directly from Issue & Manage (always against live keys)
  useEffect(() => {
    if (!initialBundleJson) return;
    setFileError(null);
    setBundleText(initialBundleJson);
    setKeysetMode("live");
    setAttachedDoc(null);
    setAttachedDocName(null);
    setAttachedDocError(null);
    void runVerify(initialBundleJson, "live", simulateStale, null, true);
    onConsumeInitialBundle?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialBundleJson]);

  useEffect(() => {
    if (bundleText.trim() && result !== null) {
      void runVerify(bundleText, keysetMode, simulateStale);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [simulateStale]);

  const handleFile = async (file: File) => {
    setFileError(null);
    if (file.size > 65536) {
      setFileError(t.fileSizeError);
      return;
    }
    const text = await readFileAsText(file);
    setBundleText(text);
    setKeysetMode("live");
    await runVerify(text, "live", simulateStale, attachedDoc, true);
  };

  const handleAttachDoc = async (file: File) => {
    setAttachedDocError(null);
    if (file.size > MAX_ATTACHED_DOC_BYTES) {
      setAttachedDocError("Attached record file exceeds the 1 MB local-only safety limit.");
      return;
    }
    const isJson =
      file.type === "application/json" || file.name.toLowerCase().endsWith(".json");
    let nextDoc: Uint8Array | Record<string, unknown> | unknown[];
    if (isJson) {
      try {
        const text = await readFileAsText(file);
        const parsed = safeParseJson(text, {
          maxBytes: 65536,
          maxDepth: 6,
          maxStringLen: 256,
          allowFloats: false,
        });
        if (parsed !== null && typeof parsed === "object") {
          nextDoc = parsed as Record<string, unknown> | unknown[];
        } else {
          setAttachedDocError("Attached JSON record must be an object or array.");
          return;
        }
      } catch (err) {
        setAttachedDocError(
          err instanceof Error
            ? `Invalid JSON record file: ${err.message}`
            : "Could not safely parse attached JSON record."
        );
        return;
      }
    } else {
      nextDoc = await readFileAsBytes(file);
    }
    setAttachedDoc(nextDoc);
    setAttachedDocName(file.name);
    if (bundleText.trim()) {
      await runVerify(bundleText, keysetMode, simulateStale, nextDoc, false);
    }
  };

  const handleDetachDoc = async () => {
    setAttachedDoc(null);
    setAttachedDocName(null);
    setAttachedDocError(null);
    if (docInputRef.current) {
      docInputRef.current.value = "";
    }
    if (bundleText.trim()) {
      await runVerify(bundleText, keysetMode, simulateStale, null, false);
    }
  };

  const loadSample = async (payload: unknown, mode: KeysetMode) => {
    setFileError(null);
    const json = JSON.stringify(payload, null, 2);
    setBundleText(json);
    setKeysetMode(mode);
    await runVerify(json, mode, simulateStale, attachedDoc, true);
  };

  const attachedDocCheckStatus =
    attachedDoc !== null && result !== null
      ? result.checks.find((c) => c.id === "commitment")?.status ?? null
      : null;

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      await handleFile(file);
    }
  };

  const keySourceLabel = keysetMode === "golden" ? t.keysetGolden : t.keysetLive;

  return (
    <div className="w-full">
      {/* 1. Rich Civic Navy Gradient Hero */}
      <section className="btl-hero-surface overflow-hidden border-b-2 border-[#0A1D30]">
        <div aria-hidden="true" className="btl-hero-grid pointer-events-none absolute inset-0" />
        {/* Soft architectural pillar watermark */}
        <svg
          aria-hidden="true"
          viewBox="0 0 1200 520"
          preserveAspectRatio="xMidYMax slice"
          className="pointer-events-none absolute inset-0 h-full w-full text-white opacity-[0.06]"
          fill="none"
        >
          <path d="M90 520V110M185 520V110M1015 520V110M1110 520V110" stroke="currentColor" strokeWidth="2.5" />
          <path d="M60 110H215M985 110H1140" stroke="currentColor" strokeWidth="2.5" />
          <circle cx="600" cy="510" r="240" stroke="currentColor" strokeWidth="1.5" />
          <circle cx="600" cy="510" r="175" stroke="currentColor" strokeWidth="1" strokeDasharray="8 6" />
        </svg>

        <div className="relative mx-auto max-w-6xl px-4 py-12 md:py-16">
          <div className="grid items-center gap-10 lg:grid-cols-[1.24fr_1fr]">
            {/* Left Column: High-contrast Hero Copy + Elevated White Dropzone Card */}
            <div>
              <div className="inline-flex items-center gap-2 rounded-full border border-emerald-300/35 bg-[#0E7A5F]/25 px-3 py-1 text-[11px] font-semibold tracking-wide text-emerald-100">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-300" />
                {t.bentoBadgeOffline}
              </div>

              <h1 className="mt-4 text-[30px] font-bold leading-[1.18] tracking-[-0.025em] text-white md:text-[46px]">
                {t.heroTitle}
              </h1>
              <p className="mt-3 max-w-xl text-base leading-[1.6] text-slate-200 md:text-[18px]">
                {t.heroSubtitle}
              </p>

              {/* Floating Elevated White Dropzone Card */}
              <div className="btl-card-raised mt-7 border-white/80 p-5 text-[#0F2942] md:p-6">
                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setIsDragging(true);
                  }}
                  onDragLeave={() => setIsDragging(false)}
                  onDrop={(e) => void handleDrop(e)}
                  className={`btl-dropzone rounded-xl border-2 border-dashed px-5 py-7 text-center transition-all ${
                    isDragging
                      ? "btl-dropzone-active border-[#0E7A5F] bg-[#E6F4F0]/55"
                      : "border-[#B6C6D8] bg-[#F7F9FC] hover:border-[#0F2942]/70 hover:bg-[#EEF3F9]/70"
                  }`}
                >
                  <input
                    ref={fileInputRef}
                    id="bundle-file-input"
                    name="bundle_file"
                    type="file"
                    accept=".json,application/json"
                    className="sr-only"
                    aria-label={t.ariaUploadBundle}
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file) void handleFile(file);
                    }}
                  />
                  <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-2xl border border-[#D6E0EB] bg-white shadow-xs">
                    <svg
                      aria-hidden="true"
                      className="btl-upload-icon h-6 w-6 text-[#0F2942]"
                      viewBox="0 0 24 24"
                      fill="none"
                      stroke="currentColor"
                      strokeWidth="1.9"
                    >
                      <path d="M12 16V4m0 0l-4 4m4-4l4 4" strokeLinecap="round" strokeLinejoin="round" />
                      <path d="M4 17v1a2 2 0 002 2h12a2 2 0 002-2v-1" strokeLinecap="round" />
                    </svg>
                  </div>
                  <p className="text-sm font-bold text-[#0F2942]">{t.dropzoneTitle}</p>
                  <p className="mt-1 text-xs text-[#4A6178]">
                    {t.dropzoneHintPrefix} <span className="font-mono font-semibold">.json</span>{" "}
                    {t.dropzoneHintSuffix}
                  </p>
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="focus-ring btl-btn-primary mt-4 inline-flex h-10 items-center rounded-lg bg-[#0F2942] px-5 text-sm font-semibold text-white hover:bg-[#163656]"
                  >
                    {t.chooseFileBtn}
                  </button>
                  {fileError && (
                    <p role="alert" className="mt-2.5 text-xs font-semibold text-[#B91C1C]">
                      {fileError}
                    </p>
                  )}
                </div>

                {/* Tactile Color-Coded Sample Pill Buttons */}
                <div className="mt-4 space-y-2.5">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-semibold text-[#4A6178]">{t.trySample}</span>
                    <button
                      type="button"
                      onClick={() => void loadSample(getGoldenSampleBundle(), "golden")}
                      className="focus-ring btl-btn-tactile rounded-full border border-[#0E7A5F]/35 bg-[#E6F4F0] px-3 py-1 font-semibold text-[#0B5D48] hover:border-[#0E7A5F]"
                    >
                      {t.sampleValid}
                    </button>
                    <button
                      type="button"
                      onClick={() => void loadSample(getTamperedCommitmentBundle(), "golden")}
                      className="focus-ring btl-btn-tactile rounded-full border border-[#B91C1C]/30 bg-[#FEE2E2] px-3 py-1 font-semibold text-[#991B1B] hover:border-[#B91C1C]"
                    >
                      {t.sampleTampered}
                    </button>
                    <button
                      type="button"
                      onClick={() => void loadSample(getUnloggedMissingProofBundle(), "golden")}
                      className="focus-ring btl-btn-tactile rounded-full border border-[#B91C1C]/30 bg-[#FEE2E2] px-3 py-1 font-semibold text-[#991B1B] hover:border-[#B91C1C]"
                    >
                      {t.sampleMissing}
                    </button>
                    <button
                      type="button"
                      onClick={() => void loadSample(getSingleWitnessBundle(), "golden")}
                      className="focus-ring btl-btn-tactile rounded-full border border-[#B45309]/35 bg-[#FEF3C7] px-3 py-1 font-semibold text-[#92400E] hover:border-[#B45309]"
                    >
                      {t.sampleWitnesses}
                    </button>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <label
                      htmlFor="simulate-stale-checkbox"
                      className="flex cursor-pointer items-center gap-1.5 font-medium text-[#92400E]"
                    >
                      <input
                        id="simulate-stale-checkbox"
                        name="simulate_stale"
                        type="checkbox"
                        checked={simulateStale}
                        onChange={(e) => setSimulateStale(e.target.checked)}
                        className="h-3.5 w-3.5 accent-[#B45309]"
                      />
                      {t.simulateStale}
                    </label>

                    {onGoToManage && (
                      <button
                        type="button"
                        onClick={onGoToManage}
                        className="focus-ring text-[#334E68] transition-colors hover:text-[#0F2942]"
                      >
                        {t.noFileYetPrefix}{" "}
                        <span className="font-semibold text-[#0F2942] underline underline-offset-2">
                          {t.noFileYetLink}
                        </span>
                      </button>
                    )}
                  </div>
                </div>

                {/* Optional Local-Only Record File Attachment (BTL:v1 digest recomputation) */}
                <div className="mt-4 rounded-xl border border-[#D6E0EB] bg-[#F7F9FC] px-3.5 py-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label
                      htmlFor="attached-record-doc-input"
                      className="text-xs font-semibold text-[#0F2942]"
                    >
                      Attach Record File (Optional) to Recompute Digest
                    </label>
                    <div className="flex items-center gap-2">
                      <input
                        ref={docInputRef}
                        id="attached-record-doc-input"
                        name="attached_record_doc"
                        type="file"
                        accept=".json,application/json,.txt,.pdf,application/octet-stream"
                        className="sr-only"
                        aria-label={t.ariaAttachDoc}
                        onChange={(e) => {
                          const file = e.target.files?.[0];
                          if (file) void handleAttachDoc(file);
                        }}
                      />
                      <button
                        type="button"
                        onClick={() => docInputRef.current?.click()}
                        className="focus-ring rounded-lg border border-[#B6C6D8] bg-white px-2.5 py-1 text-[11px] font-semibold text-[#0F2942] hover:border-[#0F2942]"
                      >
                        {attachedDocName ? "Change File" : "Choose Record File"}
                      </button>
                      {attachedDocName && (
                        <button
                          type="button"
                          onClick={() => void handleDetachDoc()}
                          className="focus-ring rounded-lg px-2 py-1 text-[11px] font-medium text-[#4A6178] hover:text-[#991B1B]"
                        >
                          Remove
                        </button>
                      )}
                    </div>
                  </div>
                  <p className="mt-1 text-[11px] text-[#4A6178]">
                    {attachedDocName
                      ? `Attached locally (never uploaded): ${attachedDocName}`
                      : 'Recomputes SHA-256("BTL:v1" || N || SHA-256(D)) in your browser — zero upload.'}
                  </p>
                  {attachedDocError && (
                    <p role="alert" className="mt-1.5 text-[11px] font-semibold text-[#B91C1C]">
                      {attachedDocError}
                    </p>
                  )}
                  {attachedDocCheckStatus === "pass" && (
                    <p
                      data-testid="attached-doc-status"
                      className="mt-2 inline-flex items-center gap-1.5 rounded-full border border-[#0E7A5F]/35 bg-[#E6F4F0] px-2.5 py-0.5 text-[11px] font-semibold text-[#0B5D48]"
                    >
                      <span aria-hidden="true">✓</span> Document Bytes Matched
                    </p>
                  )}
                  {attachedDocCheckStatus === "fail" && (
                    <p
                      data-testid="attached-doc-status"
                      role="alert"
                      className="mt-2 inline-flex items-center gap-1.5 rounded-full border border-[#B91C1C]/35 bg-[#FEE2E2] px-2.5 py-0.5 text-[11px] font-semibold text-[#991B1B]"
                    >
                      <span aria-hidden="true">✗</span> Document Bytes Mismatch
                    </p>
                  )}
                </div>

                {/* Collapsed Advanced: Paste JSON or Switch Keys */}
                <div className="mt-4 border-t border-[#D6E0EB] pt-3">
                  <button
                    type="button"
                    aria-expanded={advancedOpen}
                    onClick={() => setAdvancedOpen((prev) => !prev)}
                    className="focus-ring flex w-full items-center justify-between rounded-lg px-1 py-0.5 text-left text-xs font-medium text-[#4A6178] transition-colors hover:text-[#0F2942]"
                  >
                    <span>{t.advancedToggle}</span>
                    <span className="font-mono text-[11px]">
                      {advancedOpen ? t.hideLabel : t.showLabel}
                    </span>
                  </button>

                  {advancedOpen && (
                    <div className="btl-menu-drop mt-3 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <label
                          htmlFor="bundle-json-input"
                          className="font-semibold text-[#334E68]"
                        >
                          {t.pasteJsonLabel}
                        </label>
                        <div className="flex items-center gap-2">
                          <label htmlFor="trust-keyset-select" className="text-[#4A6178]">
                            {t.trustKeysetLabel}
                          </label>
                          <select
                            id="trust-keyset-select"
                            name="trust_keyset"
                            aria-label="Pinned keyset selection"
                            value={keysetMode}
                            onChange={(e) => setKeysetMode(e.target.value as KeysetMode)}
                            className="focus-ring rounded-lg border border-[#B6C6D8] bg-white px-2 py-1 text-xs text-[#0F2942]"
                          >
                            <option value="live">{t.keysetLive}</option>
                            <option value="golden">{t.keysetGolden}</option>
                          </select>
                        </div>
                      </div>

                      <textarea
                        id="bundle-json-input"
                        name="bundle_json"
                        value={bundleText}
                        onChange={(e) => {
                          setBundleText(e.target.value);
                          setKeysetMode("live");
                          setFileError(null);
                        }}
                        rows={6}
                        spellCheck={false}
                        placeholder='{"bundle_version": "1.0", ...}'
                        className="focus-ring w-full rounded-lg border border-[#B6C6D8] bg-[#F7F9FC] p-3 font-mono text-xs text-[#0F2942]"
                      />

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={verifying || !bundleText.trim()}
                          onClick={() =>
                            void runVerify(bundleText, keysetMode, simulateStale, attachedDoc, true)
                          }
                          className="focus-ring btl-btn-primary inline-flex h-10 items-center rounded-lg bg-[#0F2942] px-4 text-sm font-semibold text-white hover:bg-[#163656] disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          {verifying ? t.verifyingBtn : t.verifyOfflineBtn}
                        </button>
                        {bundleText && (
                          <button
                            type="button"
                            onClick={() => {
                              setBundleText("");
                              setKeysetMode("live");
                              setResult(null);
                              setFileError(null);
                              setAttachedDoc(null);
                              setAttachedDocName(null);
                              setAttachedDocError(null);
                              if (docInputRef.current) docInputRef.current.value = "";
                            }}
                            className="focus-ring btl-btn-tactile inline-flex h-10 items-center rounded-lg border border-[#B6C6D8] bg-white px-4 text-sm font-medium text-[#334E68] hover:bg-[#F7F9FC]"
                          >
                            {t.clearBtn}
                          </button>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* Right Column: Interactive Walkthrough */}
            <div className="w-full">
              <HeroWalkthrough />
            </div>
          </div>
        </div>
      </section>

      {/* 2. Verification Result Stage */}
      {(result || keysetMode === "golden") && (
        <section
          ref={resultAnchorRef}
          className="mx-auto max-w-6xl space-y-5 px-4 py-10 md:py-12"
        >
          {keysetMode === "golden" && (
            <div
              data-testid="test-keyset-badge"
              role="status"
              className="btl-reveal flex items-center gap-2.5 rounded-xl border-2 border-[#B45309]/45 bg-[#FEF3C7] px-4 py-3 text-sm font-semibold text-[#92400E] shadow-xs"
            >
              <svg
                aria-hidden="true"
                className="h-4 w-4 shrink-0 text-[#B45309]"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.2"
              >
                <path d="M12 3L2 20h20L12 3z" strokeLinejoin="round" />
                <path d="M12 9v4m0 4h.01" strokeLinecap="round" />
              </svg>
              <span>{t.testKeysetWarning}</span>
            </div>
          )}

          {result && (
            <ResultCard
              result={result}
              keySourceLabel={keySourceLabel}
              isTestKeyset={keysetMode === "golden"}
              headingRef={verdictHeadingRef}
            />
          )}

          {result?.verified && result.summary && (
            <OnlineRefreshPanel
              recordRef={result.summary.recordRef}
              isOnline={isOnline}
              isSampleTestVector={keysetMode === "golden"}
              onGoToManage={onGoToManage}
              onNetworkFailure={onNetworkFailure}
            />
          )}
        </section>
      )}

      {/* 3. Above-the-Fold "Without BTL vs. With BTL" Executive Comparison */}
      <section
        data-testid="why-btl-comparison"
        className="mx-auto max-w-6xl px-4 pt-10 md:pt-12"
      >
        <div className="btl-card overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#D6E0EB] bg-[#F7F9FC] px-6 py-4">
            <div>
              <h2 className="text-lg font-bold tracking-tight text-[#0F2942]">
                Without BTL vs. With BTL
              </h2>
              <p className="mt-0.5 text-xs text-[#4A6178]">
                Why DigiLocker, PKI signatures, or QR codes alone do not catch insider edits,
                deletions, or split-view logs.
              </p>
            </div>
            <span className="rounded-full border border-[#0E7A5F]/25 bg-[#E6F4F0] px-3 py-1 text-[11px] font-semibold text-[#0B5D48]">
              No central PII · No blockchain / tokens · Outbox adapter
            </span>
          </div>

          <div className="grid divide-y divide-[#D6E0EB] md:grid-cols-2 md:divide-x md:divide-y-0">
            <div className="bg-[#FEE2E2]/25 p-5">
              <div className="mb-3 inline-flex rounded-full bg-[#FEE2E2] px-2.5 py-0.5 text-[11px] font-bold text-[#991B1B]">
                Without BTL (Typical Portal DB)
              </div>
              <ul className="space-y-2 text-xs leading-relaxed text-[#334E68]">
                <li><strong className="text-[#991B1B]">1. Silent DB edit:</strong> Privileged row update leaves no visible history.</li>
                <li><strong className="text-[#991B1B]">2. Deleted RTI reply:</strong> Missing row disappears with no receipt proving acceptance.</li>
                <li><strong className="text-[#991B1B]">3. Backdated record:</strong> Timestamp rewritten quietly inside the database.</li>
                <li><strong className="text-[#991B1B]">4. Unilateral 1-key issue:</strong> Single compromised officer account can issue records.</li>
                <li><strong className="text-[#991B1B]">5. Operator split-view fork:</strong> Different histories shown to different auditors.</li>
              </ul>
            </div>

            <div className="bg-[#E6F4F0]/30 p-5">
              <div className="mb-3 inline-flex rounded-full bg-[#E6F4F0] px-2.5 py-0.5 text-[11px] font-bold text-[#0B5D48]">
                With BTL (Non-Invasive Overlay)
              </div>
              <ul className="space-y-2 text-xs leading-relaxed text-[#0F2942]">
                <li><strong className="text-[#0B5D48]">1. Silent DB edit:</strong> COMP-09 flags <code className="font-mono">tampered</code> commitment mismatch.</li>
                <li><strong className="text-[#0B5D48]">2. Deleted RTI reply:</strong> Signed receipt &amp; log entry prove deletion immediately.</li>
                <li><strong className="text-[#0B5D48]">3. Backdated record:</strong> <code className="font-mono">NORMAL &gt;24h</code> rejected (HTTP 422); <code className="font-mono">BACKFILL</code> badged amber.</li>
                <li><strong className="text-[#0B5D48]">4. Unilateral 1-key issue:</strong> Dual-key Ed25519 enforcement rejects 1-key writes (HTTP 422).</li>
                <li><strong className="text-[#0B5D48]">5. Operator split-view fork:</strong> 2-of-3 honest witnesses refuse non-extending roots (HTTP 409).</li>
              </ul>
            </div>
          </div>

          <div className="border-t border-[#D6E0EB] bg-white px-6 py-2.5 text-[11px] text-[#4A6178]">
            Runs as a non-invasive outbox adapter alongside <strong className="text-[#0F2942]">DigiLocker</strong>,{" "}
            <strong className="text-[#0F2942]">API Setu</strong>, and{" "}
            <strong className="text-[#0F2942]">DILRMP 3.0</strong> — storing only sealed commitments,
            with zero central PII and zero blockchain or tokens.
          </div>
        </div>
      </section>

      {/* 4. Asymmetric Civic Bento Grid (Scannable Overview!) */}
      <section className="mx-auto max-w-6xl px-4 py-12 md:py-16">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-12 md:gap-5">
          {/* Tile A: Large Dark Navy Anchor */}
          <article className="btl-bento btl-bento-dark flex flex-col justify-between p-6 md:col-span-7 md:p-7">
            <div>
              <span className="inline-flex rounded-full border border-emerald-300/30 bg-[#0E7A5F]/30 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-100">
                {t.bentoBadgeOffline}
              </span>
              <h2 className="mt-3 text-xl font-bold tracking-tight text-white md:text-2xl">
                {t.trustOfflineTitle}
              </h2>
              <p className="mt-2 max-w-lg text-sm leading-relaxed text-slate-200">
                {t.trustOfflineBody}
              </p>
            </div>
            <div className="mt-6 grid grid-cols-3 gap-3 border-t border-white/15 pt-5">
              <div>
                <div className="font-mono text-2xl font-bold text-emerald-300">0</div>
                <div className="mt-0.5 text-[11px] text-slate-300">{t.bentoStatZeroCalls}</div>
              </div>
              <div>
                <div className="font-mono text-2xl font-bold text-white">2 / 3</div>
                <div className="mt-0.5 text-[11px] text-slate-300">{t.bentoStatWitness}</div>
              </div>
              <div>
                <div className="font-mono text-2xl font-bold text-amber-300">64 KB</div>
                <div className="mt-0.5 text-[11px] text-slate-300">{t.bentoStatMaxFile}</div>
              </div>
            </div>
          </article>

          {/* Tile B: Emerald Privacy Tint */}
          <article className="btl-bento flex flex-col justify-between border-[#0E7A5F]/30 bg-[#E6F4F0] p-6 md:col-span-5">
            <div>
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-white text-[#0E7A5F] shadow-xs">
                <svg aria-hidden="true" className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <rect x="5" y="11" width="14" height="10" rx="2" />
                  <path d="M8 11V7a4 4 0 018 0v4" strokeLinecap="round" />
                </svg>
              </div>
              <h2 className="mt-4 text-lg font-bold text-[#0F2942]">{t.trustNoPiiTitle}</h2>
              <p className="mt-1.5 text-sm leading-relaxed text-[#0B5D48]">{t.trustNoPiiBody}</p>
            </div>
            <div className="mt-5 space-y-2 text-xs font-medium">
              <div className="rounded-lg border border-[#0E7A5F]/20 bg-white/80 px-3 py-2 text-[#334E68]">
                {t.bentoNoPiiOff}
              </div>
              <div className="rounded-lg border border-[#0E7A5F]/30 bg-white px-3 py-2 text-[#0B5D48]">
                {t.bentoNoPiiOn}
              </div>
            </div>
          </article>

          {/* Tile C: White Card — Linked History */}
          <article className="btl-bento flex flex-col justify-between bg-white p-6 md:col-span-4">
            <div>
              <h3 className="text-base font-bold text-[#0F2942]">{t.trustHistoryTitle}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[#4A6178]">{t.trustHistoryBody}</p>
            </div>
            <div className="mt-5 flex flex-wrap items-center gap-1.5 text-[11px] font-semibold">
              <span className="rounded-full border border-[#D6E0EB] bg-[#F7F9FC] px-2.5 py-1 text-[#334E68]">
                v1 Superseded
              </span>
              <span aria-hidden="true" className="text-[#4A6178]">→</span>
              <span className="rounded-full border border-[#B45309]/30 bg-[#FEF3C7] px-2.5 py-1 text-[#92400E]">
                v2
              </span>
              <span aria-hidden="true" className="text-[#4A6178]">→</span>
              <span className="rounded-full border border-[#B91C1C]/30 bg-[#FEE2E2] px-2.5 py-1 text-[#991B1B]">
                Revoked
              </span>
            </div>
          </article>

          {/* Tile D: Amber Tint — RTI 30-Day Check */}
          <article className="btl-bento flex flex-col justify-between border-[#B45309]/30 bg-[#FEF3C7] p-6 md:col-span-4">
            <div>
              <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-white text-[#B45309] shadow-xs">
                <svg aria-hidden="true" className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="12" cy="12" r="9" />
                  <path d="M12 7v5l3 2" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </div>
              <h3 className="mt-3 text-base font-bold text-[#0F2942]">{t.bentoRtiTitle}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[#92400E]">{t.bentoRtiBody}</p>
            </div>
          </article>

          {/* Tile E: Interactive Quick Language Switcher */}
          <article className="btl-bento flex flex-col justify-between bg-white p-6 md:col-span-4">
            <div>
              <h3 className="text-base font-bold text-[#0F2942]">{t.bentoLangTitle}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[#4A6178]">{t.bentoLangBody}</p>
            </div>
            <div className="mt-5 flex flex-wrap gap-2">
              {(
                [
                  { code: "en", label: "English" },
                  { code: "hi", label: "हिन्दी" },
                  { code: "mr", label: "मराठी" },
                ] as { code: Lang; label: string }[]
              ).map((item) => {
                const active = lang === item.code;
                return (
                  <button
                    key={item.code}
                    type="button"
                    onClick={() => setLang(item.code)}
                    className={`focus-ring btl-btn-tactile rounded-full border px-3.5 py-1.5 text-xs font-semibold ${
                      active
                        ? "border-[#0F2942] bg-[#0F2942] text-white"
                        : "border-[#D6E0EB] bg-[#F7F9FC] text-[#0F2942] hover:border-[#0F2942]"
                    }`}
                  >
                    {item.label}
                  </button>
                );
              })}
            </div>
          </article>
        </div>
      </section>

      {/* 4. Eraser-Style Diagram 1 */}
      <section className="border-t-2 border-[#D6E0EB] bg-white">
        <div className="mx-auto max-w-6xl px-4 py-12 md:py-16">
          <div className="mb-6 max-w-2xl">
            <h2 className="text-[24px] font-bold tracking-[-0.02em] text-[#0F2942] md:text-[30px]">
              {t.diagram1Heading}
            </h2>
            <p className="mt-2 text-base text-[#4A6178]">{t.diagram1Sub}</p>
          </div>
          <FlowDiagram />
        </div>
      </section>

      {/* 5. Oversight Pillars + Diagram 2 */}
      <section className="border-t-2 border-[#D6E0EB] bg-[#EEF3F9]">
        <div className="mx-auto max-w-6xl px-4 py-12 md:py-16">
          <div className="mb-10 max-w-2xl">
            <h2 className="text-[24px] font-bold tracking-[-0.02em] text-[#0F2942] md:text-[30px]">
              {t.oversightHeading}
            </h2>
            <p className="mt-2 text-base text-[#4A6178]">{t.oversightSub}</p>
          </div>

          <div className="mb-10 grid gap-5 md:grid-cols-3">
            <article className="btl-bento border-t-4 border-t-[#0F2942] bg-white p-6">
              <span className="inline-flex rounded-lg bg-[#E6EDF5] px-2.5 py-1 font-mono text-xs font-bold text-[#0F2942]">
                01
              </span>
              <h3 className="mt-3 text-lg font-bold text-[#0F2942]">{t.pillar1Title}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[#4A6178]">{t.pillar1Body}</p>
            </article>

            <article className="btl-bento border-t-4 border-t-[#0E7A5F] bg-white p-6">
              <span className="inline-flex rounded-lg bg-[#E6F4F0] px-2.5 py-1 font-mono text-xs font-bold text-[#0B5D48]">
                02
              </span>
              <h3 className="mt-3 text-lg font-bold text-[#0F2942]">{t.pillar2Title}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[#4A6178]">{t.pillar2Body}</p>
            </article>

            <article className="btl-bento border-t-4 border-t-[#B45309] bg-white p-6">
              <span className="inline-flex rounded-lg bg-[#FEF3C7] px-2.5 py-1 font-mono text-xs font-bold text-[#92400E]">
                03
              </span>
              <h3 className="mt-3 text-lg font-bold text-[#0F2942]">{t.pillar3Title}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[#4A6178]">{t.pillar3Body}</p>
            </article>
          </div>

          <SystemBoundaryDiagram />
        </div>
      </section>

      {/* 6. Explore Demo Scenarios (Top-Bordered Civic Cards) */}
      <section className="border-t-2 border-[#D6E0EB] bg-white">
        <div className="mx-auto max-w-6xl px-4 py-12 md:py-16">
          <div className="mb-8 flex flex-wrap items-end justify-between gap-3">
            <div>
              <h2 className="text-[24px] font-bold tracking-[-0.02em] text-[#0F2942] md:text-[30px]">
                {t.scenariosHeading}
              </h2>
              <p className="mt-1.5 text-sm text-[#4A6178]">{t.scenariosSub}</p>
            </div>
            {onOpenAboutLimits && (
              <button
                type="button"
                onClick={onOpenAboutLimits}
                className="focus-ring btl-btn-tactile rounded-lg border border-[#D6E0EB] bg-[#F7F9FC] px-3.5 py-2 text-xs font-semibold text-[#0F2942] hover:border-[#0F2942]"
              >
                {t.readHonestLimits}
              </button>
            )}
          </div>

          <div className="grid gap-5 md:grid-cols-3">
            {scenarioCards.map((card) => (
              <button
                key={card.id}
                type="button"
                onClick={() => onSelectScenario?.(card.id)}
                className={`focus-ring btl-bento group flex flex-col overflow-hidden border-t-4 ${card.accentTop} bg-white text-left`}
              >
                <div className="overflow-hidden border-b border-[#D6E0EB] bg-[#F7F9FC]">
                  <img
                    src={card.img}
                    alt={card.alt}
                    className="h-36 w-full object-cover transition-transform duration-300 group-hover:scale-[1.04]"
                  />
                </div>
                <div className="flex flex-1 flex-col p-5">
                  <span
                    className={`mb-2 inline-flex w-fit rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${card.chipClass}`}
                  >
                    {card.chipLabel}
                  </span>
                  <h3 className="text-base font-bold text-[#0F2942]">{card.title}</h3>
                  <p className="mt-1.5 text-sm leading-relaxed text-[#4A6178]">{card.body}</p>
                  <span className="mt-auto inline-flex items-center gap-1 pt-4 text-xs font-bold text-[#0F2942]">
                    {t.openScenario}
                    <span
                      aria-hidden="true"
                      className="transition-transform duration-200 group-hover:translate-x-1"
                    >
                      →
                    </span>
                  </span>
                </div>
              </button>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
};

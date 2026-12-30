import React, { useCallback, useEffect, useRef, useState } from "react";
import pinnedKeysRaw from "../config/pinnedKeys.json";
import { verifyProofBundle, type PinnedKeyStore, type VerificationResult } from "../crypto";
import { useI18n } from "../i18n/I18nContext";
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
}

export const VerifierView: React.FC<VerifierViewProps> = ({
  isOnline,
  referenceNowSec,
  onOpenAboutLimits,
  onSelectScenario,
}) => {
  const { t } = useI18n();
  const [bundleText, setBundleText] = useState("");
  const [keysetMode, setKeysetMode] = useState<KeysetMode>("live");
  const [simulateStale, setSimulateStale] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [result, setResult] = useState<VerificationResult | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const scenarioCards: {
    id: DeptSection;
    title: string;
    body: string;
    img: string;
    alt: string;
  }[] = [
    {
      id: "revenue",
      title: t.scenarioRevTitle,
      body: t.scenarioRevBody,
      img: "/assets/revenue-cert.svg",
      alt: t.scenarioRevTitle,
    },
    {
      id: "rti",
      title: t.scenarioRtiTitle,
      body: t.scenarioRtiBody,
      img: "/assets/rti-folder.svg",
      alt: t.scenarioRtiTitle,
    },
    {
      id: "land",
      title: t.scenarioLandTitle,
      body: t.scenarioLandBody,
      img: "/assets/land-parcel.svg",
      alt: t.scenarioLandTitle,
    },
  ];

  const runVerify = useCallback(
    async (text: string, mode: KeysetMode, staleToggle: boolean) => {
      if (!text.trim()) {
        setResult(null);
        return;
      }
      setVerifying(true);
      try {
        const pinnedKeys = mode === "golden" ? GOLDEN_TEST_KEYSTORE : LIVE_PINNED_KEYS;
        const effectiveNow =
          referenceNowSec ??
          (mode === "golden" ? GOLDEN_TIMESTAMP_UNIX + 300 : Math.floor(Date.now() / 1000));

        const res = await verifyProofBundle(text, {
          pinnedKeys,
          nowSec: effectiveNow,
          staleThresholdHours: 24,
          simulateStale: staleToggle,
        });
        setResult(res);
      } finally {
        setVerifying(false);
      }
    },
    [referenceNowSec]
  );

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
    const text = await file.text();
    setBundleText(text);
    setKeysetMode("live");
    await runVerify(text, "live", simulateStale);
  };

  const loadSample = async (payload: unknown, mode: KeysetMode) => {
    setFileError(null);
    const json = JSON.stringify(payload, null, 2);
    setBundleText(json);
    setKeysetMode(mode);
    await runVerify(json, mode, simulateStale);
  };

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
      {/* 1. Hero Verification Band */}
      <section className="relative overflow-hidden border-b border-[#E2E8F0] bg-white">
        <svg
          aria-hidden="true"
          viewBox="0 0 1200 500"
          preserveAspectRatio="xMidYMax slice"
          className="pointer-events-none absolute inset-0 h-full w-full text-[#0F2942] opacity-[0.045]"
          fill="none"
        >
          <path d="M120 500V120M220 500V120M980 500V120M1080 500V120" stroke="currentColor" strokeWidth="2" />
          <path d="M80 120H260M940 120H1120M100 100H240M960 100H1100" stroke="currentColor" strokeWidth="2" />
          <path d="M170 100V48M1030 100V48M0 499H1200" stroke="currentColor" strokeWidth="1.5" />
          <circle cx="600" cy="480" r="210" stroke="currentColor" strokeWidth="1.5" />
          <circle cx="600" cy="480" r="160" stroke="currentColor" strokeWidth="1" strokeDasharray="6 6" />
        </svg>

        <div className="relative mx-auto max-w-6xl px-4 py-12 md:py-16">
          <div className="grid items-center gap-10 lg:grid-cols-[1.22fr_1fr]">
            <div>
              <h1 className="text-[28px] font-bold leading-[1.2] tracking-[-0.025em] text-[#0F2942] md:text-[44px]">
                {t.heroTitle}
              </h1>
              <p className="mt-3 max-w-xl text-base leading-[1.6] text-[#334E68] md:text-[18px]">
                {t.heroSubtitle}
              </p>

              {/* Upload / Drop Certificate Bundle Card */}
              <div className="btl-card-raised mt-7 p-5">
                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setIsDragging(true);
                  }}
                  onDragLeave={() => setIsDragging(false)}
                  onDrop={(e) => void handleDrop(e)}
                  className={`rounded-xl border-[1.5px] border-dashed px-5 py-7 text-center transition-colors ${
                    isDragging
                      ? "border-[#0F2942] bg-[#F1F5F9]"
                      : "border-[#CBD5E1] bg-[#F7F9FC] hover:border-[#0F2942]/60"
                  }`}
                >
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".json,application/json"
                    className="sr-only"
                    aria-label="Upload certificate proof bundle JSON file"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file) void handleFile(file);
                    }}
                  />
                  <svg
                    aria-hidden="true"
                    className="mx-auto mb-2.5 h-8 w-8 text-[#0F2942]"
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="1.7"
                  >
                    <path d="M12 16V4m0 0l-4 4m4-4l4 4" strokeLinecap="round" strokeLinejoin="round" />
                    <path d="M4 17v1a2 2 0 002 2h12a2 2 0 002-2v-1" strokeLinecap="round" />
                  </svg>
                  <p className="text-sm font-semibold text-[#0F2942]">{t.dropzoneTitle}</p>
                  <p className="mt-1 text-xs text-[#4A6178]">
                    {t.dropzoneHintPrefix} <span className="font-mono">.json</span>{" "}
                    {t.dropzoneHintSuffix}
                  </p>
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="focus-ring mt-4 inline-flex h-10 items-center rounded-lg bg-[#0F2942] px-5 text-sm font-medium text-white transition-colors hover:bg-[#163656]"
                  >
                    {t.chooseFileBtn}
                  </button>
                  {fileError && (
                    <p role="alert" className="mt-2.5 text-xs font-semibold text-[#B91C1C]">
                      {fileError}
                    </p>
                  )}
                </div>

                {/* Quiet inline sample links + stale toggle */}
                <div className="mt-4 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 text-xs">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[#4A6178]">
                    <span>{t.trySample}</span>
                    <button
                      type="button"
                      onClick={() => void loadSample(getGoldenSampleBundle(), "golden")}
                      className="focus-ring font-medium text-[#0B5D48] underline underline-offset-2 hover:text-[#0E7A5F]"
                    >
                      {t.sampleValid}
                    </button>
                    <span aria-hidden="true">·</span>
                    <button
                      type="button"
                      onClick={() => void loadSample(getTamperedCommitmentBundle(), "golden")}
                      className="focus-ring font-medium text-[#991B1B] underline underline-offset-2 hover:text-[#B91C1C]"
                    >
                      {t.sampleTampered}
                    </button>
                    <span aria-hidden="true">·</span>
                    <button
                      type="button"
                      onClick={() => void loadSample(getUnloggedMissingProofBundle(), "golden")}
                      className="focus-ring font-medium text-[#991B1B] underline underline-offset-2 hover:text-[#B91C1C]"
                    >
                      {t.sampleMissing}
                    </button>
                    <span aria-hidden="true">·</span>
                    <button
                      type="button"
                      onClick={() => void loadSample(getSingleWitnessBundle(), "golden")}
                      className="focus-ring font-medium text-[#991B1B] underline underline-offset-2 hover:text-[#B91C1C]"
                    >
                      {t.sampleWitnesses}
                    </button>
                  </div>

                  <label className="flex cursor-pointer items-center gap-1.5 font-medium text-[#92400E]">
                    <input
                      type="checkbox"
                      checked={simulateStale}
                      onChange={(e) => setSimulateStale(e.target.checked)}
                      className="h-3.5 w-3.5 accent-[#B45309]"
                    />
                    {t.simulateStale}
                  </label>
                </div>

                {/* Collapsed Advanced: Paste JSON or Switch Keys */}
                <div className="mt-4 border-t border-[#E2E8F0] pt-3">
                  <button
                    type="button"
                    aria-expanded={advancedOpen}
                    onClick={() => setAdvancedOpen((prev) => !prev)}
                    className="focus-ring flex w-full items-center justify-between text-left text-xs font-medium text-[#4A6178] transition-colors hover:text-[#0F2942]"
                  >
                    <span>{t.advancedToggle}</span>
                    <span className="font-mono text-[11px]">
                      {advancedOpen ? t.hideLabel : t.showLabel}
                    </span>
                  </button>

                  {advancedOpen && (
                    <div className="mt-3 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <label
                          htmlFor="bundle-json-input"
                          className="font-medium text-[#334E68]"
                        >
                          {t.pasteJsonLabel}
                        </label>
                        <div className="flex items-center gap-2">
                          <span className="text-[#4A6178]">{t.trustKeysetLabel}</span>
                          <select
                            aria-label="Pinned keyset selection"
                            value={keysetMode}
                            onChange={(e) => setKeysetMode(e.target.value as KeysetMode)}
                            className="focus-ring rounded-lg border border-[#CBD5E1] bg-white px-2 py-1 text-xs text-[#0F2942]"
                          >
                            <option value="live">{t.keysetLive}</option>
                            <option value="golden">{t.keysetGolden}</option>
                          </select>
                        </div>
                      </div>

                      <textarea
                        id="bundle-json-input"
                        value={bundleText}
                        onChange={(e) => {
                          setBundleText(e.target.value);
                          setKeysetMode("live");
                          setFileError(null);
                        }}
                        rows={6}
                        spellCheck={false}
                        placeholder='{"bundle_version": "1.0", ...}'
                        className="focus-ring w-full rounded-lg border border-[#CBD5E1] bg-[#F7F9FC] p-3 font-mono text-xs text-[#0F2942]"
                      />

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={verifying || !bundleText.trim()}
                          onClick={() => void runVerify(bundleText, keysetMode, simulateStale)}
                          className="focus-ring inline-flex h-10 items-center rounded-lg bg-[#0F2942] px-4 text-sm font-medium text-white transition-colors hover:bg-[#163656] disabled:cursor-not-allowed disabled:opacity-50"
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
                            }}
                            className="focus-ring inline-flex h-10 items-center rounded-lg border border-[#CBD5E1] bg-white px-4 text-sm font-medium text-[#334E68] transition-colors hover:bg-[#F7F9FC]"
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

            <div className="w-full">
              <HeroWalkthrough />
            </div>
          </div>
        </div>
      </section>

      {/* 2. Verification Result Stage */}
      {(result || keysetMode === "golden") && (
        <section className="mx-auto max-w-6xl space-y-5 px-4 py-10 md:py-12">
          {keysetMode === "golden" && (
            <div
              data-testid="test-keyset-badge"
              role="status"
              className="flex items-center gap-2.5 rounded-xl border border-[#B45309]/40 bg-[#FEF3C7] px-4 py-2.5 text-sm font-semibold text-[#92400E]"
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
            />
          )}

          {result?.verified && result.summary && (
            <OnlineRefreshPanel recordRef={result.summary.recordRef} isOnline={isOnline} />
          )}
        </section>
      )}

      {/* 3. Trust Strip */}
      <section className="border-y border-[#E2E8F0] bg-[#F7F9FC]">
        <div className="mx-auto grid max-w-6xl gap-6 px-4 py-8 md:grid-cols-3 md:gap-8">
          <div>
            <h2 className="text-sm font-semibold text-[#0F2942]">{t.trustNoPiiTitle}</h2>
            <p className="mt-1 text-sm text-[#4A6178]">{t.trustNoPiiBody}</p>
          </div>
          <div>
            <h2 className="text-sm font-semibold text-[#0F2942]">{t.trustOfflineTitle}</h2>
            <p className="mt-1 text-sm text-[#4A6178]">{t.trustOfflineBody}</p>
          </div>
          <div>
            <h2 className="text-sm font-semibold text-[#0F2942]">{t.trustHistoryTitle}</h2>
            <p className="mt-1 text-sm text-[#4A6178]">{t.trustHistoryBody}</p>
          </div>
        </div>
      </section>

      {/* 4. Eraser-Style Diagram 1 */}
      <section className="mx-auto max-w-6xl px-4 py-12 md:py-16">
        <div className="mb-6 max-w-2xl">
          <h2 className="text-[22px] font-bold tracking-[-0.02em] text-[#0F2942] md:text-[28px]">
            {t.diagram1Heading}
          </h2>
          <p className="mt-2 text-base text-[#4A6178]">{t.diagram1Sub}</p>
        </div>
        <FlowDiagram />
      </section>

      {/* 5. Oversight Pillars + Diagram 2 */}
      <section className="border-t border-[#E2E8F0] bg-white">
        <div className="mx-auto max-w-6xl px-4 py-12 md:py-16">
          <div className="mb-10 max-w-2xl">
            <h2 className="text-[22px] font-bold tracking-[-0.02em] text-[#0F2942] md:text-[28px]">
              {t.oversightHeading}
            </h2>
            <p className="mt-2 text-base text-[#4A6178]">{t.oversightSub}</p>
          </div>

          <div className="mb-12 grid gap-8 md:grid-cols-3">
            <div>
              <div className="flex items-center gap-3">
                <span className="font-mono text-sm font-bold text-[#0E7A5F]">01</span>
                <svg aria-hidden="true" className="h-5 w-5 text-[#0F2942]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7">
                  <rect x="4" y="3" width="16" height="18" rx="2" />
                  <path d="M8 8h8M8 12h8M8 16h5" strokeLinecap="round" />
                </svg>
              </div>
              <h3 className="mt-3 text-lg font-semibold text-[#0F2942]">{t.pillar1Title}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[#4A6178]">{t.pillar1Body}</p>
            </div>

            <div>
              <div className="flex items-center gap-3">
                <span className="font-mono text-sm font-bold text-[#0E7A5F]">02</span>
                <svg aria-hidden="true" className="h-5 w-5 text-[#0F2942]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7">
                  <path d="M12 3l8 3v6c0 5-3.4 8.4-8 9.8C7.4 20.4 4 17 4 12V6l8-3z" strokeLinejoin="round" />
                  <path d="M8.5 12.2l2.3 2.3 4.7-5" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </div>
              <h3 className="mt-3 text-lg font-semibold text-[#0F2942]">{t.pillar2Title}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[#4A6178]">{t.pillar2Body}</p>
            </div>

            <div>
              <div className="flex items-center gap-3">
                <span className="font-mono text-sm font-bold text-[#0E7A5F]">03</span>
                <svg aria-hidden="true" className="h-5 w-5 text-[#0F2942]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7">
                  <circle cx="12" cy="12" r="9" />
                  <path d="M12 7v5l3 2" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </div>
              <h3 className="mt-3 text-lg font-semibold text-[#0F2942]">{t.pillar3Title}</h3>
              <p className="mt-1.5 text-sm leading-relaxed text-[#4A6178]">{t.pillar3Body}</p>
            </div>
          </div>

          <SystemBoundaryDiagram />
        </div>
      </section>

      {/* 6. Explore Demo Scenarios */}
      <section className="border-t border-[#E2E8F0] bg-[#F7F9FC]">
        <div className="mx-auto max-w-6xl px-4 py-12 md:py-16">
          <div className="mb-8 flex flex-wrap items-end justify-between gap-3">
            <div>
              <h2 className="text-[22px] font-bold tracking-[-0.02em] text-[#0F2942] md:text-[28px]">
                {t.scenariosHeading}
              </h2>
              <p className="mt-1.5 text-sm text-[#4A6178]">{t.scenariosSub}</p>
            </div>
            {onOpenAboutLimits && (
              <button
                type="button"
                onClick={onOpenAboutLimits}
                className="focus-ring text-xs font-semibold text-[#0F2942] underline underline-offset-2 hover:text-[#163656]"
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
                className="focus-ring btl-card group flex flex-col overflow-hidden text-left transition-all hover:-translate-y-0.5 hover:border-[#CBD5E1] hover:shadow-md"
              >
                <div className="overflow-hidden border-b border-[#E2E8F0] bg-[#F7F9FC]">
                  <img
                    src={card.img}
                    alt={card.alt}
                    className="h-36 w-full object-cover transition-transform duration-200 group-hover:scale-[1.02]"
                  />
                </div>
                <div className="flex flex-1 flex-col p-5">
                  <h3 className="text-base font-semibold text-[#0F2942]">{card.title}</h3>
                  <p className="mt-1.5 text-sm leading-relaxed text-[#4A6178]">{card.body}</p>
                  <span className="mt-auto inline-flex items-center gap-1 pt-4 text-xs font-semibold text-[#0F2942]">
                    {t.openScenario}
                    <span aria-hidden="true" className="transition-transform group-hover:translate-x-0.5">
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

import React, { useCallback, useEffect, useRef, useState } from "react";
import pinnedKeysRaw from "../config/pinnedKeys.json";
import { verifyProofBundle, type PinnedKeyStore, type VerificationResult } from "../crypto";
import {
  getGoldenSampleBundle,
  getSingleWitnessBundle,
  getTamperedCommitmentBundle,
  getUnloggedMissingProofBundle,
  GOLDEN_TEST_KEYSTORE,
  GOLDEN_TIMESTAMP_UNIX,
} from "../samples/goldenSamples";
import { LimitsBanner } from "./LimitsBanner";
import { OnlineRefreshPanel } from "./OnlineRefreshPanel";
import { ResultCard } from "./ResultCard";

const LIVE_PINNED_KEYS = pinnedKeysRaw as unknown as PinnedKeyStore;

type KeysetMode = "live" | "golden";

interface VerifierViewProps {
  isOnline: boolean;
  /** Optional clock override for deterministic tests. */
  referenceNowSec?: number;
}

export const VerifierView: React.FC<VerifierViewProps> = ({ isOnline, referenceNowSec }) => {
  const [bundleText, setBundleText] = useState("");
  const [keysetMode, setKeysetMode] = useState<KeysetMode>("live");
  const [simulateStale, setSimulateStale] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [result, setResult] = useState<VerificationResult | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const runVerify = useCallback(
    async (text: string, mode: KeysetMode, staleToggle: boolean) => {
      if (!text.trim()) {
        setResult(null);
        return;
      }
      setVerifying(true);
      try {
        const pinnedKeys = mode === "golden" ? GOLDEN_TEST_KEYSTORE : LIVE_PINNED_KEYS;
        // For the synthetic golden vector fixture (dated 2026-12-30T10:40:00Z),
        // default to a fresh reference clock (+5 min) unless overridden by test prop
        // so the demo toggle visibly flips Fresh -> Stale (>24h) live!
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

  // Re-evaluate freshness live when Simulate Stale toggle changes (without mutating proof)
  useEffect(() => {
    if (bundleText.trim() && result !== null) {
      void runVerify(bundleText, keysetMode, simulateStale);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [simulateStale]);

  const handleFile = async (file: File) => {
    setFileError(null);
    if (file.size > 65536) {
      setFileError("Bundle file exceeds 64 KB safety limit.");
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

  const keySourceLabel =
    keysetMode === "golden"
      ? "Golden Vector Test Keyset (public keys only)"
      : "Live Demo Pinned Keys (public-manifest.json)";

  return (
    <div className="space-y-6">
      {/* Hero Input Panel */}
      <section className="rounded-xl border border-[#E2E8F0] bg-white p-6 shadow-xs">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-xl font-semibold text-[#0F2942]">
              Verify a Proof Bundle Offline
            </h2>
            <p className="mt-1 text-sm text-[#334E68]">
              Upload or paste a <span className="font-mono text-xs">DM-12</span> W3C VC 2.0 proof
              bundle. All Ed25519, RFC 9162 Merkle, and C2SP witness checks run locally in your
              browser with <strong>zero network calls</strong>.
            </p>
          </div>

          {/* ADR-06 Live Stale Toggle */}
          <label className="flex cursor-pointer items-center gap-2 rounded-lg border border-[#B45309]/30 bg-[#FEF3C7]/60 px-3 py-2 text-xs font-medium text-[#92400E]">
            <input
              type="checkbox"
              checked={simulateStale}
              onChange={(e) => setSimulateStale(e.target.checked)}
              className="h-4 w-4 accent-[#B45309]"
            />
            Simulate Stale Checkpoint (&gt;24h)
          </label>
        </div>

        {/* Quick Judge Sample Buttons */}
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void loadSample(getGoldenSampleBundle(), "golden")}
            className="focus-ring rounded-lg bg-[#0E7A5F] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#0B5D48]"
          >
            Load Golden Sample Bundle
          </button>
          <button
            type="button"
            onClick={() => void loadSample(getTamperedCommitmentBundle(), "golden")}
            className="focus-ring rounded-lg border border-[#B91C1C]/40 bg-[#FEE2E2] px-3 py-2 text-xs font-semibold text-[#991B1B] hover:bg-[#fecaca]"
          >
            Try Tampered Bundle
          </button>
          <button
            type="button"
            onClick={() => void loadSample(getUnloggedMissingProofBundle(), "golden")}
            className="focus-ring rounded-lg border border-[#B91C1C]/40 bg-[#FEE2E2] px-3 py-2 text-xs font-semibold text-[#991B1B] hover:bg-[#fecaca]"
          >
            Try Unlogged / Missing Proof
          </button>
          <button
            type="button"
            onClick={() => void loadSample(getSingleWitnessBundle(), "golden")}
            className="focus-ring rounded-lg border border-[#B91C1C]/40 bg-[#FEE2E2] px-3 py-2 text-xs font-semibold text-[#991B1B] hover:bg-[#fecaca]"
          >
            Try 1-of-3 Witness Bundle
          </button>
        </div>

        {/* Drag-and-drop / file picker */}
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={(e) => void handleDrop(e)}
          className={`mt-4 rounded-xl border-2 border-dashed p-4 text-center transition-colors ${
            isDragging
              ? "border-[#0F2942] bg-[#E6F4F0]/40"
              : "border-[#E2E8F0] bg-[#F7F9FC]"
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            className="sr-only"
            aria-label="Upload DM-12 proof bundle JSON file"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void handleFile(file);
            }}
          />
          <p className="text-sm text-[#334E68]">
            Drag and drop a <span className="font-mono text-xs">.json</span> proof bundle here, or{" "}
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="focus-ring font-semibold text-[#0F2942] underline hover:text-[#334E68]"
            >
              choose a file from your device
            </button>
            .
          </p>
          {fileError && (
            <p role="alert" className="mt-2 text-xs font-semibold text-[#B91C1C]">
              {fileError}
            </p>
          )}
        </div>

        {/* Paste JSON */}
        <div className="mt-4">
          <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="bundle-json-input" className="text-xs font-semibold text-[#334E68]">
              Or paste DM-12 Proof Bundle JSON
            </label>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              {keysetMode === "golden" && (
                <span
                  data-testid="test-keyset-badge"
                  role="status"
                  className="inline-flex items-center rounded-full border border-[#B45309]/50 bg-[#FEF3C7] px-2.5 py-0.5 text-[11px] font-bold text-[#92400E]"
                >
                  Test Vector Keyset — Not Live Trust Anchor
                </span>
              )}
              <span className="text-[#334E68]">Keyset:</span>
              <select
                aria-label="Pinned keyset selection"
                value={keysetMode}
                onChange={(e) => setKeysetMode(e.target.value as KeysetMode)}
                className="focus-ring rounded border border-[#E2E8F0] bg-white px-2 py-1 text-xs text-[#0F2942]"
              >
                <option value="live">Live Demo Pinned Keys</option>
                <option value="golden">Golden Vector Test Keyset</option>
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
            rows={7}
            spellCheck={false}
            placeholder='{"@context": ["https://www.w3.org/ns/credentials/v2", ...], "bundle_version": "1.0", ...}'
            className="focus-ring w-full rounded-lg border border-[#E2E8F0] bg-[#F7F9FC] p-3 font-mono text-xs text-[#0F2942]"
          />
        </div>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={verifying || !bundleText.trim()}
            onClick={() => void runVerify(bundleText, keysetMode, simulateStale)}
            className="focus-ring rounded-lg bg-[#0F2942] px-5 py-2.5 text-sm font-semibold text-white hover:bg-[#193b5c] disabled:cursor-not-allowed disabled:opacity-50"
          >
            {verifying ? "Verifying locally…" : "Verify Bundle Offline"}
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
              className="focus-ring rounded-lg border border-[#E2E8F0] bg-white px-4 py-2.5 text-sm font-medium text-[#334E68] hover:bg-[#F7F9FC]"
            >
              Clear
            </button>
          )}
        </div>
      </section>

      {/* Verification Output */}
      {result && (
        <ResultCard
          result={result}
          keySourceLabel={keySourceLabel}
          isTestKeyset={keysetMode === "golden"}
        />
      )}

      {/* Optional Online Refresh Enhancement (FS-12) */}
      {result?.verified && result.summary && (
        <OnlineRefreshPanel recordRef={result.summary.recordRef} isOnline={isOnline} />
      )}

      {/* Always-accessible Compact Limits Callout */}
      <LimitsBanner compact />
    </div>
  );
};

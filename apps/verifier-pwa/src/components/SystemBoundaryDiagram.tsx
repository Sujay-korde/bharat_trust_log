import React, { useState } from "react";
import { useI18n } from "../i18n/I18nContext";

type DiagramMode = "simple" | "technical";

export const SystemBoundaryDiagram: React.FC = () => {
  const { t } = useI18n();
  const [mode, setMode] = useState<DiagramMode>("simple");
  const isTech = mode === "technical";

  return (
    <div className="btl-card overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-white px-5 py-3.5">
        <div>
          <h3 className="text-base font-semibold text-[#0F2942]">
            {t.boundaryCardTitle}
          </h3>
          <p className="text-xs text-[#4A6178]">
            {isTech ? t.boundaryTechSub : t.boundarySimpleSub}
          </p>
        </div>

        <div
          role="group"
          aria-label="Oversight diagram detail level"
          className="inline-flex rounded-lg border border-[#E2E8F0] bg-[#F1F5F9] p-0.5"
        >
          <button
            type="button"
            aria-pressed={!isTech}
            onClick={() => setMode("simple")}
            className={`focus-ring rounded-md px-3 py-1 text-xs font-medium transition-colors ${
              !isTech ? "bg-white text-[#0F2942] shadow-xs" : "text-[#4A6178] hover:text-[#0F2942]"
            }`}
          >
            {t.simpleView}
          </button>
          <button
            type="button"
            aria-pressed={isTech}
            onClick={() => setMode("technical")}
            className={`focus-ring rounded-md px-3 py-1 text-xs font-medium transition-colors ${
              isTech ? "bg-white text-[#0F2942] shadow-xs" : "text-[#4A6178] hover:text-[#0F2942]"
            }`}
          >
            {t.technicalView}
          </button>
        </div>
      </div>

      {/* Dot-grid diagram stage */}
      <div className="diagram-stage p-5 md:p-8">
        <div className="grid gap-4 lg:grid-cols-[1fr_auto_1fr_auto_1.15fr] lg:items-center">
          {/* Issuing Departments */}
          <div className="diagram-node p-4">
            {isTech && (
              <span className="mb-2 inline-flex rounded bg-[#0F2942] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-white">
                TB-1 · Dept Emulators
              </span>
            )}
            <h4 className="text-sm font-semibold text-[#0F2942]">{t.boundaryDeptTitle}</h4>
            <p className="mt-1 text-xs text-[#4A6178]">
              {isTech
                ? "MH Revenue, RTI & Land processes with isolated SQLite WAL stores and dual Ed25519 keys."
                : t.boundaryDeptSimple}
            </p>
            <div className="mt-3 flex flex-wrap gap-1.5 text-[11px] font-medium text-[#334E68]">
              {t.boundaryDeptTags.map((tag) => (
                <span key={tag} className="rounded bg-[#F1F5F9] px-2 py-0.5">
                  {tag}
                </span>
              ))}
            </div>
          </div>

          {/* Connector 1 */}
          <div className="flex flex-col items-center justify-center gap-1 text-center">
            <span className={`text-[#334E68] ${isTech ? "font-mono text-[10px]" : "text-[11px] font-medium"}`}>
              {isTech ? "BTL:v1 hash only" : t.boundaryLink1Simple}
            </span>
            <svg className="hidden h-5 w-10 text-[#0F2942] lg:block" viewBox="0 0 40 20" fill="none" aria-hidden="true">
              <path d="M2 10H36" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
              <path d="M31 5L37 10L31 15" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            <svg className="h-5 w-5 text-[#0F2942] lg:hidden" viewBox="0 0 20 20" fill="none" aria-hidden="true">
              <path d="M10 2V16" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
              <path d="M5 12L10 17L15 12" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>

          {/* Public Append-Only Log */}
          <div className="diagram-node border-[#0F2942]/35 p-4">
            {isTech && (
              <span className="mb-2 inline-flex rounded bg-[#0F2942] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-white">
                TB-2 · btl-core Log
              </span>
            )}
            <h4 className="text-sm font-semibold text-[#0F2942]">{t.boundaryLogTitle}</h4>
            <p className="mt-1 text-xs text-[#4A6178]">
              {isTech
                ? "RFC 9162 Merkle tree + W3C VC 2.0 proof issuance. Never stores nonces or citizen PII."
                : t.boundaryLogSimple}
            </p>
            <div className="mt-3 rounded-lg bg-[#F7F9FC] px-2.5 py-1.5 text-[11px] font-medium text-[#0B5D48]">
              {isTech ? "RFC 9162 consistency proof" : t.boundaryLogBadgeSimple}
            </div>
          </div>

          {/* Connector 2 */}
          <div className="flex flex-col items-center justify-center gap-1 text-center">
            <span className={`text-[#334E68] ${isTech ? "font-mono text-[10px]" : "text-[11px] font-medium"}`}>
              {isTech ? "C2SP checkpoint" : t.boundaryLink2Simple}
            </span>
            <svg className="hidden h-5 w-10 text-[#0E7A5F] lg:block" viewBox="0 0 40 20" fill="none" aria-hidden="true">
              <path d="M2 10H36" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
              <path d="M31 5L37 10L31 15" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            <svg className="h-5 w-5 text-[#0E7A5F] lg:hidden" viewBox="0 0 20 20" fill="none" aria-hidden="true">
              <path d="M10 2V16" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
              <path d="M5 12L10 17L15 12" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>

          {/* Witnesses & Auditors */}
          <div className="flex flex-col gap-3">
            <div className="diagram-node border-[#0E7A5F]/40 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <h4 className="text-[13px] font-semibold text-[#0F2942]">
                  {t.boundaryWitnessTitle}
                </h4>
                {isTech && (
                  <span className="rounded bg-[#E6F4F0] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#0B5D48]">
                    TB-3
                  </span>
                )}
              </div>
              <p className="mt-1 text-[11px] text-[#4A6178]">
                {isTech
                  ? "3 C2SP v1.1.0 witness processes checking RFC 9162 consistency before cosigning."
                  : t.boundaryWitnessSimple}
              </p>
            </div>

            <div className="diagram-node border-[#B45309]/35 p-3.5">
              <div className="flex items-center justify-between gap-2">
                <h4 className="text-[13px] font-semibold text-[#0F2942]">
                  {t.boundaryAuditorTitle}
                </h4>
                {isTech && (
                  <span className="rounded bg-[#FEF3C7] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#92400E]">
                    COMP-09 / 10
                  </span>
                )}
              </div>
              <p className="mt-1 text-[11px] text-[#4A6178]">
                {isTech
                  ? "Record Monitor (COMP-09) & Log Monitor (COMP-10) flag edits, deletions, backdating & split views."
                  : t.boundaryAuditorSimple}
              </p>
            </div>

            {isTech && (
              <div className="diagram-node border-[#CBD5E1] bg-[#F1F5F9]/70 px-3 py-2 text-[10px] font-mono text-[#334E68]">
                TB-4: Browser verifier (offline @noble/ed25519 + pinnedKeys.json)
              </div>
            )}
          </div>
        </div>

        {isTech && (
          <p className="mt-5 rounded-lg border border-[#B45309]/30 bg-[#FEF3C7]/60 px-3 py-2 text-xs text-[#92400E]">
            <strong>Simulated independence note (A02):</strong> In this prototype, TB-1, TB-2, and
            TB-3 run as separate local processes on a single host with separate SQLite WAL files.
          </p>
        )}
      </div>
    </div>
  );
};

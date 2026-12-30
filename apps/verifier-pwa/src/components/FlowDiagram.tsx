import React, { useState } from "react";
import { useI18n } from "../i18n/I18nContext";

type DiagramMode = "simple" | "technical";

export const FlowDiagram: React.FC = () => {
  const { t } = useI18n();
  const [mode, setMode] = useState<DiagramMode>("simple");
  const isTech = mode === "technical";

  return (
    <div className="btl-card overflow-hidden">
      {/* Header + Segmented View Switch */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#E2E8F0] bg-white px-5 py-3.5">
        <div>
          <h3 className="text-base font-semibold text-[#0F2942]">
            {t.diagram1CardTitle}
          </h3>
          <p className="text-xs text-[#4A6178]">
            {isTech ? t.diagram1TechSub : t.diagram1SimpleSub}
          </p>
        </div>

        <div
          role="group"
          aria-label="Verification diagram detail level"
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

      {/* Eraser-style dot-grid canvas */}
      <div className="diagram-stage p-5 md:p-8">
        <div className="grid gap-3 md:grid-cols-[1fr_auto_1fr_auto_1fr_auto_1fr_auto_1.05fr] md:items-center">
          {t.flowSteps.map((step, idx) => (
            <React.Fragment key={step.techTitle}>
              <div className="diagram-node flex flex-col justify-center px-3.5 py-3.5 text-center">
                <div className="mx-auto mb-1.5 flex h-6 w-6 items-center justify-center rounded-full bg-[#F1F5F9] text-[11px] font-bold text-[#0F2942]">
                  {idx + 1}
                </div>
                <p className="text-[13px] font-semibold leading-snug text-[#0F2942]">
                  {isTech ? step.techTitle : step.simpleTitle}
                </p>
                <p
                  className={`mt-1 leading-snug text-[#4A6178] ${
                    isTech ? "font-mono text-[10px] break-words" : "text-[11px]"
                  }`}
                >
                  {isTech ? step.techDetail : step.simpleDetail}
                </p>
              </div>

              <div aria-hidden="true" className="flex items-center justify-center">
                <svg className="hidden h-5 w-6 text-[#0F2942] md:block" viewBox="0 0 24 20" fill="none">
                  <path d="M2 10H20" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
                  <path d="M15 5L21 10L15 15" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
                <svg className="h-5 w-5 text-[#0F2942] md:hidden" viewBox="0 0 20 20" fill="none">
                  <path d="M10 2V16" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
                  <path d="M5 12L10 17L15 12" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              </div>
            </React.Fragment>
          ))}

          {/* Outcome pair: Emerald Valid + Crimson Fail Branch */}
          <div className="flex flex-col gap-2.5">
            <div className="rounded-xl border border-[#0E7A5F] bg-[#E6F4F0] px-3.5 py-3 text-center shadow-xs">
              <p className="text-[13px] font-bold text-[#0B5D48]">
                {isTech ? "MATCH_BOUNDED" : t.flowVerifiedSimple}
              </p>
              <p className={`mt-0.5 text-[#0B5D48] ${isTech ? "font-mono text-[10px]" : "text-[11px]"}`}>
                {isTech ? "All offline checks pass" : t.flowVerifiedSimpleSub}
              </p>
            </div>
            <div className="flex items-center justify-center gap-1.5 text-[10px] font-medium text-[#991B1B]">
              <span aria-hidden="true" className="h-px w-4 border-t border-dashed border-[#B91C1C]" />
              <span>{isTech ? "Fail-closed (C1)" : t.ifAnyCheckFails}</span>
              <span aria-hidden="true" className="h-px w-4 border-t border-dashed border-[#B91C1C]" />
            </div>
            <div className="rounded-xl border border-dashed border-[#B91C1C] bg-[#FEE2E2] px-3.5 py-2.5 text-center">
              <p className="text-[13px] font-bold text-[#991B1B]">
                {isTech ? "NOT_VERIFIED" : t.flowInvalidSimple}
              </p>
              <p className={`mt-0.5 text-[#991B1B] ${isTech ? "font-mono text-[10px]" : "text-[11px]"}`}>
                {isTech ? "Invalid proof / missing quorum" : t.flowInvalidSimpleSub}
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

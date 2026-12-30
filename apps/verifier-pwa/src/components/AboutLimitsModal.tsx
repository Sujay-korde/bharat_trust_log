import React, { useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n/I18nContext";
import { MeasuredScaleCard } from "./MeasuredScaleCard";

interface AboutLimitsModalProps {
  open: boolean;
  onClose: () => void;
}

export const AboutLimitsModal: React.FC<AboutLimitsModalProps> = ({ open, onClose }) => {
  const { t } = useI18n();
  const [refsOpen, setRefsOpen] = useState(false);
  const closeBtnRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    closeBtnRef.current?.focus();
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#0A1D30]/50 p-4 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="about-limits-title"
      onClick={onClose}
    >
      <div
        className="btl-reveal max-h-[88vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-[#E2E8F0] bg-white p-6 shadow-xl md:p-8"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4 border-b border-[#E2E8F0] pb-4">
          <div>
            <h2 id="about-limits-title" className="text-xl font-bold tracking-tight text-[#0F2942]">
              {t.aboutTitle}
            </h2>
            <p className="mt-1 text-sm text-[#4A6178]">{t.aboutSub}</p>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            onClick={onClose}
            aria-label={t.aboutCloseAria}
            className="focus-ring flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#E2E8F0] text-[#334E68] transition-colors hover:bg-[#F1F5F9] hover:text-[#0F2942]"
          >
            <svg
              aria-hidden="true"
              className="h-4 w-4"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <path d="M18 6L6 18M6 6l12 12" strokeLinecap="round" />
            </svg>
          </button>
        </div>

        <div className="mt-5 space-y-5">
          <div className="rounded-xl border border-[#0E7A5F]/20 bg-[#E6F4F0]/55 p-4 text-sm leading-relaxed text-[#0B5D48]">
            <p className="font-semibold text-[#0F2942]">{t.aboutWhatChecksTitle}</p>
            <p className="mt-1">{t.aboutWhatChecksBody}</p>
          </div>

          <div>
            <h3 className="mb-3 text-sm font-semibold text-[#0F2942]">
              {t.aboutNonGuaranteesTitle}
            </h3>
            <div className="grid gap-3 sm:grid-cols-2">
              {t.aboutLimits.map((item) => (
                <article
                  key={item.title}
                  className="rounded-xl border border-[#E2E8F0] bg-[#F7F9FC] p-4"
                >
                  <h4 className="text-sm font-semibold text-[#0F2942]">{item.title}</h4>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#334E68]">{item.body}</p>
                </article>
              ))}
            </div>
          </div>

          <MeasuredScaleCard />

          <div className="rounded-xl border border-[#B45309]/25 bg-[#FEF3C7]/60 px-4 py-3 text-xs leading-relaxed text-[#92400E]">
            {t.aboutPrototypeNotice}
          </div>

          {/* Subtle expandable reference footnote */}
          <div className="rounded-xl border border-[#E2E8F0]">
            <button
              type="button"
              aria-expanded={refsOpen}
              onClick={() => setRefsOpen((prev) => !prev)}
              className="focus-ring flex w-full items-center justify-between px-4 py-2.5 text-left text-xs font-medium text-[#4A6178] transition-colors hover:bg-[#F7F9FC] hover:text-[#0F2942]"
            >
              <span>{t.aboutRefFootnote}</span>
              <span className="font-mono text-[11px]">{refsOpen ? t.hideLabel : t.showLabel}</span>
            </button>
            {refsOpen && (
              <div className="border-t border-[#E2E8F0] bg-[#F7F9FC] px-4 py-3 text-[11px] leading-relaxed text-[#334E68]">
                <ul className="space-y-1 font-mono">
                  <li>
                    <strong>A02</strong> — Single-host simulated independence across issuing
                    departments (TB-1), log operator (TB-2), and witnesses/monitors (TB-3).
                  </li>
                  <li>
                    <strong>T14</strong> — Simultaneous operator + witness quorum collusion residual
                    limit.
                  </li>
                  <li>
                    <strong>T15</strong> — Coerced or colluding dual-key signing officers.
                  </li>
                  <li>
                    <strong>T17</strong> — Origin factual-truth boundary (log proves committed
                    inclusion, not real-world truth).
                  </li>
                  <li>
                    <strong>T18 / ADR-05</strong> — Pre-adoption records prior to{" "}
                    <span>coverage_start_date</span>.
                  </li>
                  <li>
                    <strong>HMAC Key Note</strong> — Prototype read-only HMAC key used for
                    uniqueness tags in parcel conflict checks.
                  </li>
                </ul>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

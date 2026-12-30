import React from "react";
import { useI18n } from "../i18n/I18nContext";
import type { Lang } from "../i18n/translations";

export type AppTab = "verify" | "demo" | "monitors";
export type TextScale = 14 | 16 | 18;

interface AppShellProps {
  activeTab: AppTab;
  onSelectTab: (tab: AppTab) => void;
  isOnline: boolean;
  textScale: TextScale;
  onChangeTextScale: (scale: TextScale) => void;
  highContrast: boolean;
  onToggleHighContrast: () => void;
  onOpenAboutLimits: () => void;
  children: React.ReactNode;
}

export const AppShell: React.FC<AppShellProps> = ({
  activeTab,
  onSelectTab,
  isOnline,
  textScale,
  onChangeTextScale,
  highContrast,
  onToggleHighContrast,
  onOpenAboutLimits,
  children,
}) => {
  const { lang, setLang, t } = useI18n();

  const tabs: { id: AppTab; label: string }[] = [
    { id: "verify", label: t.tabVerify },
    { id: "demo", label: t.tabManage },
    { id: "monitors", label: t.tabAudit },
  ];

  const scaleOptions: { size: TextScale; label: string; aria: string }[] = [
    { size: 14, label: "A-", aria: t.decreaseText },
    { size: 16, label: "A", aria: t.defaultText },
    { size: 18, label: "A+", aria: t.increaseText },
  ];

  return (
    <div className="flex min-h-screen flex-col bg-[var(--btl-canvas)] text-[var(--btl-ink)]">
      {/* Two-Row MyGov-Inspired Header (Single ARIA banner landmark) */}
      <header role="banner" className="sticky top-0 z-30 w-full bg-white">
        {/* Row 1: Accessibility & Demo Notice Utility Strip (#0A1D30, 34px) */}
        <div className="btl-utility-strip w-full bg-[#0A1D30] text-white">
          <div className="mx-auto flex min-h-[34px] max-w-6xl flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-1 text-[12px]">
            <div className="flex items-center gap-3">
              <a href="#main-content" className="btl-skip-link">
                {t.skipToMain}
              </a>
              <span className="font-semibold tracking-wide text-slate-100">
                {t.demoBanner}
              </span>
            </div>

            <div className="flex items-center gap-2 sm:gap-3">
              <a
                href="#main-content"
                className="hidden text-slate-200 underline-offset-2 hover:text-white hover:underline sm:inline"
              >
                {t.skipToMain}
              </a>

              <span aria-hidden="true" className="hidden h-3 w-px bg-white/25 sm:inline-block" />

              {/* Font scaling controls */}
              <div className="flex items-center gap-0.5" role="group" aria-label={t.textSizeAria}>
                {scaleOptions.map((opt) => {
                  const active = textScale === opt.size;
                  return (
                    <button
                      key={opt.size}
                      type="button"
                      aria-label={opt.aria}
                      aria-pressed={active}
                      onClick={() => onChangeTextScale(opt.size)}
                      className={`rounded px-1.5 py-0.5 text-[11px] font-semibold transition-colors ${
                        active
                          ? "bg-white text-[#0A1D30]"
                          : "text-slate-200 hover:bg-white/15 hover:text-white"
                      }`}
                    >
                      {opt.label}
                    </button>
                  );
                })}
              </div>

              <span aria-hidden="true" className="h-3 w-px bg-white/25" />

              {/* High-contrast toggle */}
              <button
                type="button"
                aria-pressed={highContrast}
                onClick={onToggleHighContrast}
                className={`rounded border px-2 py-0.5 text-[11px] font-medium transition-colors ${
                  highContrast
                    ? "border-white bg-white text-[#0A1D30]"
                    : "border-white/30 text-slate-100 hover:bg-white/15"
                }`}
              >
                {t.contrastLabel}
              </button>

              <span aria-hidden="true" className="h-3 w-px bg-white/25" />

              {/* Live language selector: EN / हिन्दी / मराठी */}
              <label className="sr-only" htmlFor="btl-lang-select">
                {t.languageAria}
              </label>
              <select
                id="btl-lang-select"
                value={lang}
                onChange={(e) => setLang(e.target.value as Lang)}
                aria-label={t.languageAria}
                className="cursor-pointer rounded border border-white/35 bg-[#0A1D30] px-2 py-0.5 text-[11px] font-semibold text-white"
              >
                <option value="en">EN</option>
                <option value="hi">हिन्दी</option>
                <option value="mr">मराठी</option>
              </select>
            </div>
          </div>
        </div>

        {/* Row 2: Crisp White Primary Header (68px) */}
        <div className="border-b border-[#E2E8F0] bg-white">
          <div className="mx-auto flex h-[68px] max-w-6xl items-center justify-between gap-4 px-4">
            {/* Brand: custom civic shield (no official emblem) */}
            <button
              type="button"
              onClick={() => onSelectTab("verify")}
              className="focus-ring flex shrink-0 items-center gap-2.5 rounded-lg py-1 pr-2 text-left"
            >
              <svg
                aria-hidden="true"
                className="h-9 w-9 shrink-0"
                viewBox="0 0 40 40"
                fill="none"
              >
                <rect width="40" height="40" rx="10" fill="#0F2942" />
                <path
                  d="M20 7.5L31.5 12.2V20.2C31.5 27.1 26.6 32.5 20 34.4C13.4 32.5 8.5 27.1 8.5 20.2V12.2L20 7.5Z"
                  fill="#FFFFFF"
                  fillOpacity="0.12"
                  stroke="#FFFFFF"
                  strokeWidth="1.75"
                  strokeLinejoin="round"
                />
                <path
                  d="M14.5 20.4L18.2 24.1L25.6 16.5"
                  stroke="#E6F4F0"
                  strokeWidth="2.4"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
              <div className="leading-tight">
                <div className="text-[15px] font-bold tracking-tight text-[#0F2942]">
                  {t.brandTitle}
                </div>
                <div className="text-[11px] font-medium text-[#4A6178]">{t.brandSubtitle}</div>
              </div>
            </button>

            {/* Center: Exactly 3 navigation tabs */}
            <nav aria-label="Primary" className="flex h-full items-stretch gap-1 overflow-x-auto sm:gap-2">
              {tabs.map((tab) => {
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => onSelectTab(tab.id)}
                    aria-current={active ? "page" : undefined}
                    className={`focus-ring relative flex items-center whitespace-nowrap px-2.5 text-sm font-medium transition-colors sm:px-4 ${
                      active ? "text-[#0F2942]" : "text-[#4A6178] hover:text-[#0F2942]"
                    }`}
                  >
                    <span>{tab.label}</span>
                    {active && (
                      <span
                        aria-hidden="true"
                        className="absolute bottom-0 left-2 right-2 h-[2.5px] rounded-t-full bg-[#0F2942]"
                      />
                    )}
                  </button>
                );
              })}
            </nav>

            {/* Right: Single subtle connection dot pill */}
            <div className="flex shrink-0 items-center">
              <span
                data-testid="network-mode-indicator"
                className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium ${
                  isOnline
                    ? "bg-[#E6F4F0] text-[#0B5D48]"
                    : "bg-[#FEF3C7] text-[#92400E]"
                }`}
              >
                <span
                  aria-hidden="true"
                  className={`h-2 w-2 rounded-full ${isOnline ? "bg-[#0E7A5F]" : "bg-[#B45309]"}`}
                />
                {isOnline ? t.statusConnected : t.statusOffline}
              </span>
            </div>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main id="main-content" tabIndex={-1} className="w-full flex-1 focus:outline-none">
        {children}
      </main>

      {/* Single-Row Clean Footer */}
      <footer className="border-t border-[#E2E8F0] bg-white">
        <div className="mx-auto flex max-w-6xl flex-col items-start justify-between gap-3 px-4 py-5 text-xs text-[#4A6178] sm:flex-row sm:items-center">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
            {tabs.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  onSelectTab(tab.id);
                  window.scrollTo({ top: 0, behavior: "smooth" });
                }}
                className="focus-ring font-medium text-[#334E68] hover:text-[#0F2942] hover:underline"
              >
                {tab.label}
              </button>
            ))}
            <button
              type="button"
              onClick={onOpenAboutLimits}
              className="focus-ring font-semibold text-[#0F2942] hover:underline"
            >
              {t.footerAboutLimits}
            </button>
          </div>
          <p className="text-[#4A6178]">{t.footerNote}</p>
        </div>
      </footer>
    </div>
  );
};

import React, { useState } from "react";
import type { ConnectivityState } from "../hooks/useLogConnectivity";
import { useI18n } from "../i18n/I18nContext";
import type { Lang } from "../i18n/translations";

export type AppTab = "verify" | "demo" | "monitors";
export type WorkspaceRole = "citizen" | "officer" | "auditor";
export type TextScale = 14 | 16 | 18;

interface AppShellProps {
  activeTab: AppTab;
  onSelectTab: (tab: AppTab) => void;
  activeRole?: WorkspaceRole;
  onSelectRole?: (role: WorkspaceRole) => void;
  isOnline: boolean;
  connectivity?: ConnectivityState;
  textScale: TextScale;
  onChangeTextScale: (scale: TextScale) => void;
  highContrast: boolean;
  onToggleHighContrast: () => void;
  onOpenAboutLimits: () => void;
  children: React.ReactNode;
}

const TabIcon: React.FC<{ id: AppTab; active: boolean }> = ({ id, active }) => {
  const stroke = active ? "#0E7A5F" : "currentColor";
  if (id === "verify") {
    return (
      <svg aria-hidden="true" className="h-4 w-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke={stroke} strokeWidth="2">
        <path d="M12 3l8 3.5V12c0 4.8-3.3 8.1-8 9.5C7.3 20.1 4 16.8 4 12V6.5L12 3z" strokeLinejoin="round" />
        <path d="M8.5 12.2l2.3 2.3 4.7-5" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    );
  }
  if (id === "demo") {
    return (
      <svg aria-hidden="true" className="h-4 w-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke={stroke} strokeWidth="2">
        <rect x="4" y="3" width="16" height="18" rx="2" />
        <path d="M8 8h8M8 12h8M8 16h5" strokeLinecap="round" />
      </svg>
    );
  }
  return (
    <svg aria-hidden="true" className="h-4 w-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke={stroke} strokeWidth="2">
      <path d="M4 19h16M7 15v-4M12 15V7M17 15v-6" strokeLinecap="round" />
    </svg>
  );
};

export const AppShell: React.FC<AppShellProps> = ({
  activeTab,
  onSelectTab,
  activeRole,
  onSelectRole,
  isOnline,
  connectivity,
  textScale,
  onChangeTextScale,
  highContrast,
  onToggleHighContrast,
  onOpenAboutLimits,
  children,
}) => {
  const { lang, setLang, t } = useI18n();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const resolvedRole: WorkspaceRole =
    activeRole ??
    (activeTab === "demo" ? "officer" : activeTab === "monitors" ? "auditor" : "citizen");
  const resolvedStatus: ConnectivityState =
    connectivity ?? (isOnline ? "connected" : "offline");
  const statusPillStyle =
    resolvedStatus === "connected"
      ? "border-[#0E7A5F]/25 bg-[#E6F4F0] text-[#0B5D48]"
      : resolvedStatus === "degraded"
        ? "border-[#B45309]/35 bg-[#FEF3C7] text-[#92400E]"
        : "border-[#B91C1C]/30 bg-[#FEE2E2] text-[#991B1B]";
  const statusDotColor =
    resolvedStatus === "connected"
      ? "bg-[#0E7A5F]"
      : resolvedStatus === "degraded"
        ? "bg-[#B45309]"
        : "bg-[#B91C1C]";
  const statusLabel =
    resolvedStatus === "connected"
      ? t.statusConnected
      : resolvedStatus === "degraded"
        ? t.statusDegraded
        : t.statusOffline;
  const statusAria =
    resolvedStatus === "connected"
      ? t.ariaStatusConnected
      : resolvedStatus === "degraded"
        ? t.ariaStatusDegraded
        : t.ariaStatusOffline;

  const roleOptions: { id: WorkspaceRole; label: string; tab: AppTab }[] = [
    { id: "citizen", label: t.roleCitizen, tab: "verify" },
    { id: "officer", label: t.roleOfficer, tab: "demo" },
    { id: "auditor", label: t.roleAuditor, tab: "monitors" },
  ];

  const handleRoleSelect = (role: WorkspaceRole, tab: AppTab) => {
    if (onSelectRole) {
      onSelectRole(role);
    } else {
      onSelectTab(tab);
    }
    setMobileMenuOpen(false);
    if (typeof window !== "undefined" && typeof window.scrollTo === "function") {
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  };

  const tabs: { id: AppTab; label: string; sub: string }[] = [
    { id: "verify", label: t.tabVerify, sub: t.navSubVerify },
    { id: "demo", label: t.tabManage, sub: t.navSubManage },
    { id: "monitors", label: t.tabAudit, sub: t.navSubAudit },
  ];

  const scaleOptions: { size: TextScale; label: string; aria: string }[] = [
    { size: 14, label: "A-", aria: t.decreaseText },
    { size: 16, label: "A", aria: t.defaultText },
    { size: 18, label: "A+", aria: t.increaseText },
  ];

  const selectAndClose = (tab: AppTab) => {
    onSelectTab(tab);
    setMobileMenuOpen(false);
    if (typeof window !== "undefined" && typeof window.scrollTo === "function") {
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  };

  return (
    <div className="flex min-h-screen flex-col bg-[var(--btl-canvas)] text-[var(--btl-ink)]">
      {/* Two-Row Civic Portal Header (Single ARIA banner landmark) */}
      <header role="banner" className="sticky top-0 z-40 w-full bg-white shadow-xs">
        {/* Civic tri-tone top accent ribbon */}
        <div aria-hidden="true" className="btl-civic-ribbon" />

        {/* Row 1: Accessibility & Demo Notice Utility Strip (#0A1D30) */}
        <div className="btl-utility-strip w-full bg-[#0A1D30] text-white">
          <div className="mx-auto flex min-h-[34px] max-w-6xl flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-1 text-[12px]">
            <div className="flex items-center gap-3">
              <a href="#main-content" className="btl-skip-link">
                {t.skipToMain}
              </a>
              <span className="inline-flex items-center gap-1.5 font-semibold tracking-wide text-amber-100">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-[#D97706]" />
                {t.demoBanner}
              </span>
            </div>

            <div className="flex items-center gap-2 sm:gap-3">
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
                      className={`rounded px-1.5 py-0.5 text-[11px] font-semibold transition-all ${
                        active
                          ? "bg-white text-[#0A1D30] shadow-xs"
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
                className={`rounded border px-2 py-0.5 text-[11px] font-medium transition-all ${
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
                name="language"
                value={lang}
                onChange={(e) => setLang(e.target.value as Lang)}
                aria-label={t.languageAria}
                className="cursor-pointer rounded border border-white/40 bg-[#163656] px-2 py-0.5 text-[11px] font-semibold text-white transition-colors hover:bg-[#1E456B]"
              >
                <option value="en">EN</option>
                <option value="hi">हिन्दी</option>
                <option value="mr">मराठी</option>
              </select>
            </div>
          </div>
        </div>

        {/* Row 2: Elevated Civic Navigation Bar (72px) */}
        <div className="border-b-2 border-[#D6E0EB] bg-white/95 backdrop-blur-sm">
          <div className="mx-auto flex h-[72px] max-w-6xl items-center justify-between gap-3 px-4">
            {/* Brand mark */}
            <button
              type="button"
              onClick={() => selectAndClose("verify")}
              className="focus-ring group flex shrink-0 items-center gap-3 rounded-xl py-1 pr-2 text-left"
            >
              <svg
                aria-hidden="true"
                className="h-10 w-10 shrink-0 transition-transform duration-200 group-hover:scale-105"
                viewBox="0 0 40 40"
                fill="none"
              >
                <rect width="40" height="40" rx="11" fill="#0F2942" />
                <path
                  d="M20 7L31.5 11.8V20.2C31.5 27.1 26.6 32.5 20 34.4C13.4 32.5 8.5 27.1 8.5 20.2V11.8L20 7Z"
                  fill="#FFFFFF"
                  fillOpacity="0.14"
                  stroke="#FFFFFF"
                  strokeWidth="1.75"
                  strokeLinejoin="round"
                />
                <path
                  d="M14.5 20.4L18.2 24.1L25.6 16.5"
                  stroke="#6EE7B7"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
              <div className="leading-tight">
                <div className="text-[16px] font-bold tracking-tight text-[#0F2942]">
                  {t.brandTitle}
                </div>
                <div className="text-[11px] font-medium text-[#4A6178]">{t.brandSubtitle}</div>
              </div>
            </button>

            {/* Center Desktop Navigation — Exactly 3 rich primary tabs */}
            <nav
              aria-label="Primary"
              className="hidden h-full items-center gap-1.5 md:flex"
            >
              {tabs.map((tab) => {
                const active = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => selectAndClose(tab.id)}
                    aria-current={active ? "page" : undefined}
                    className={`focus-ring group relative flex h-[48px] items-center gap-2 rounded-xl px-4 text-sm font-semibold transition-all ${
                      active
                        ? "bg-[#EEF3F9] text-[#0F2942] shadow-xs"
                        : "text-[#4A6178] hover:bg-[#F7F9FC] hover:text-[#0F2942]"
                    }`}
                  >
                    <TabIcon id={tab.id} active={active} />
                    <span>{tab.label}</span>
                    {active && (
                      <span
                        aria-hidden="true"
                        className="btl-tab-bar absolute -bottom-[12px] left-3 right-3 h-[3px] rounded-t-full bg-[#0F2942]"
                      />
                    )}
                  </button>
                );
              })}
            </nav>

            {/* Right Status & Action Controls */}
            <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
              {/* Truthful 3-state connection pill with visible text + aria-label on all viewports */}
              <span
                data-testid="network-mode-indicator"
                data-status={resolvedStatus}
                role="status"
                aria-label={statusAria}
                title={statusAria}
                className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap sm:gap-2 sm:px-3 sm:py-1 sm:text-xs ${statusPillStyle}`}
              >
                <span className="relative flex h-2 w-2 shrink-0" aria-hidden="true">
                  <span
                    className={`btl-live-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${statusDotColor}`}
                  />
                  <span
                    className={`relative inline-flex h-2 w-2 rounded-full ${statusDotColor}`}
                  />
                </span>
                <span>{statusLabel}</span>
              </span>

              {/* Quick Verify CTA when on other tabs */}
              {activeTab !== "verify" && (
                <button
                  type="button"
                  onClick={() => selectAndClose("verify")}
                  className="focus-ring btl-btn-primary hidden h-9 items-center rounded-lg bg-[#0F2942] px-3.5 text-xs font-semibold text-white lg:inline-flex"
                >
                  {t.navQuickVerify}
                </button>
              )}

              {/* Mobile drawer toggle */}
              <button
                type="button"
                aria-expanded={mobileMenuOpen}
                aria-label={t.navMenuToggle}
                onClick={() => setMobileMenuOpen((prev) => !prev)}
                className="focus-ring inline-flex h-10 w-10 items-center justify-center rounded-xl border border-[#CBD5E1] bg-white text-[#0F2942] transition-colors hover:bg-[#EEF3F9] md:hidden"
              >
                {mobileMenuOpen ? (
                  <svg aria-hidden="true" className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <path d="M18 6L6 18M6 6l12 12" strokeLinecap="round" />
                  </svg>
                ) : (
                  <svg aria-hidden="true" className="h-5 w-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                    <path d="M4 7h16M4 12h16M4 17h16" strokeLinecap="round" />
                  </svg>
                )}
              </button>
            </div>
          </div>

          {/* Animated Mobile Navigation Drawer */}
          {mobileMenuOpen && (
            <div className="btl-menu-drop border-t border-[#D6E0EB] bg-[#F7F9FC] px-4 py-3 md:hidden">
              <div className="space-y-1.5">
                {tabs.map((tab) => {
                  const active = activeTab === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => selectAndClose(tab.id)}
                      className={`focus-ring flex w-full items-center gap-3 rounded-xl border px-3.5 py-2.5 text-left transition-all ${
                        active
                          ? "border-[#0F2942] bg-[#0F2942] text-white"
                          : "border-[#D6E0EB] bg-white text-[#0F2942] hover:bg-[#EEF3F9]"
                      }`}
                    >
                      <TabIcon id={tab.id} active={!active && false} />
                      <div className="leading-tight">
                        <div className="text-sm font-semibold">{tab.label}</div>
                        <div
                          className={`text-[11px] ${
                            active ? "text-slate-200" : "text-[#4A6178]"
                          }`}
                        >
                          {tab.sub}
                        </div>
                      </div>
                    </button>
                  );
                })}
                <button
                  type="button"
                  onClick={() => {
                    setMobileMenuOpen(false);
                    onOpenAboutLimits();
                  }}
                  className="focus-ring flex w-full items-center justify-between rounded-xl border border-[#D6E0EB] bg-white px-3.5 py-2.5 text-xs font-semibold text-[#334E68]"
                >
                  <span>{t.footerAboutLimits}</span>
                  <span aria-hidden="true">→</span>
                </button>
              </div>
            </div>
          )}
        </div>
        {/* Row 3: Compact Role Lens Switcher Strip */}
        <div className="border-b border-[#D6E0EB] bg-[#F7F9FC]">
          <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-2 px-4 py-1.5">
            <div
              role="group"
              aria-label={t.ariaRoleSwitcher}
              className="flex flex-wrap items-center gap-1.5"
            >
              {roleOptions.map((r) => {
                const active = resolvedRole === r.id;
                return (
                  <button
                    key={r.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => handleRoleSelect(r.id, r.tab)}
                    className={`focus-ring rounded-full border px-3 py-0.5 text-[11px] font-semibold transition-all ${
                      active
                        ? "border-[#0F2942] bg-[#0F2942] text-white shadow-xs"
                        : "border-[#CBD5E1] bg-white text-[#334E68] hover:border-[#0F2942] hover:text-[#0F2942]"
                    }`}
                  >
                    {r.label}
                  </button>
                );
              })}
            </div>
            {(resolvedRole === "officer" || resolvedRole === "auditor") && (
              <p
                data-testid="demo-role-notice"
                className="text-[11px] font-medium text-[#92400E]"
              >
                Demo role session for synthetic walkthrough — production enforces mTLS, OIDC RBAC,
                and HSM-backed dual signing.
              </p>
            )}
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main id="main-content" tabIndex={-1} className="w-full flex-1 focus:outline-none">
        {children}
      </main>

      {/* Clean Civic Footer with Top Hairline */}
      <footer className="border-t-2 border-[#D6E0EB] bg-white">
        <div className="mx-auto flex max-w-6xl flex-col items-start justify-between gap-3 px-4 py-6 text-xs text-[#4A6178] sm:flex-row sm:items-center">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
            {tabs.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => selectAndClose(tab.id)}
                className="focus-ring font-medium text-[#334E68] transition-colors hover:text-[#0F2942] hover:underline"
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

import React from "react";

export type AppTab = "verify" | "demo" | "monitors" | "limits";

interface AppShellProps {
  activeTab: AppTab;
  onSelectTab: (tab: AppTab) => void;
  isOnline: boolean;
  swReady: boolean;
  children: React.ReactNode;
}

const TABS: { id: AppTab; label: string }[] = [
  { id: "verify", label: "Verify Proof Bundle" },
  { id: "demo", label: "Demo Console" },
  { id: "monitors", label: "Oversight & Monitors" },
  { id: "limits", label: "Honest Limits" },
];

export const AppShell: React.FC<AppShellProps> = ({
  activeTab,
  onSelectTab,
  isOnline,
  swReady,
  children,
}) => {
  return (
    <div className="flex min-h-screen flex-col bg-[#F7F9FC] text-[#0F2942]">
      {/* Permanent Synthetic Demo Banner */}
      <div
        role="banner"
        className="w-full bg-[#B45309] px-4 py-1.5 text-center text-xs font-semibold tracking-wide text-white"
      >
        SYNTHETIC DEMO ONLY — DO NOT SUBMIT REAL PII
      </div>

      {/* Primary Civic Navy Header */}
      <header className="border-b border-[#0F2942]/20 bg-[#0F2942] text-white shadow-sm">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-4">
          <div className="flex items-center gap-3">
            <img
              src="/icon.svg"
              alt="Bharat Trust Log civic shield"
              className="h-10 w-10 rounded-lg border border-white/20"
            />
            <div>
              <h1 className="text-lg font-semibold leading-tight tracking-tight">
                Bharat Trust Log (BTL)
              </h1>
              <p className="text-xs text-slate-200">
                Offline-First Proof Verifier &amp; Civic Demo Console · GW-4 Prototype
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span
              data-testid="network-mode-indicator"
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                isOnline
                  ? "border-emerald-300/40 bg-[#0E7A5F] text-white"
                  : "border-amber-200/40 bg-[#B45309] text-white"
              }`}
            >
              <span
                aria-hidden="true"
                className={`h-2 w-2 rounded-full ${isOnline ? "bg-emerald-200" : "bg-amber-200"}`}
              />
              {isOnline ? "Online Connected" : "Offline Mode (Local Crypto Only)"}
            </span>
            {swReady && (
              <span className="inline-flex items-center rounded-full border border-white/25 bg-white/10 px-2.5 py-1 text-xs text-slate-100">
                Offline Ready
              </span>
            )}
            <button
              type="button"
              onClick={() => onSelectTab("limits")}
              className="focus-ring rounded-full border border-white/30 bg-white/10 px-3 py-1 text-xs font-medium text-white hover:bg-white/20"
            >
              Limits &amp; Scope
            </button>
          </div>
        </div>

        {/* Navigation Tabs */}
        <nav aria-label="Primary" className="border-t border-white/15 bg-[#163656]">
          <div className="mx-auto flex max-w-6xl gap-1 overflow-x-auto px-4">
            {TABS.map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => onSelectTab(tab.id)}
                  aria-current={active ? "page" : undefined}
                  className={`focus-ring whitespace-nowrap border-b-2 px-4 py-2.5 text-sm font-medium transition-colors ${
                    active
                      ? "border-white bg-[#0F2942] text-white"
                      : "border-transparent text-slate-200 hover:bg-white/10 hover:text-white"
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>
        </nav>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6">{children}</main>

      {/* Footer Disclosure (A02) */}
      <footer className="border-t border-[#E2E8F0] bg-white px-4 py-4 text-xs text-[#334E68]">
        <div className="mx-auto flex max-w-6xl flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
          <p>
            <strong>Simulated Independence Disclosure (A02):</strong> TB-1 departments, TB-2 log
            operator, and TB-3 witnesses/monitors run on a single host with separate SQLite WAL
            databases for demonstration only.
          </p>
          <p className="shrink-0 font-mono text-[11px] text-[#334E68]">
            CSP: connect-src &apos;self&apos; · Local Crypto Only Offline
          </p>
        </div>
      </footer>
    </div>
  );
};

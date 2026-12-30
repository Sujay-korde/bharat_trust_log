import React, { useEffect, useState } from "react";
import { AboutLimitsModal } from "./components/AboutLimitsModal";
import { AppShell, type AppTab, type TextScale, type WorkspaceRole } from "./components/AppShell";
import { DemoConsoleView, type DeptSection } from "./components/DemoConsoleView";
import { JudgeWalkthrough, type WalkthroughTarget } from "./components/JudgeWalkthrough";
import { MonitorsView } from "./components/MonitorsView";
import { VerifierView } from "./components/VerifierView";
import { useLogConnectivity } from "./hooks/useLogConnectivity";

interface RouteState {
  tab: AppTab;
  role: WorkspaceRole;
  dept: DeptSection | null;
  focusLab: boolean;
}

function parseHashRoute(hash: string): RouteState {
  const clean = hash.replace(/^#/, "").toLowerCase();
  if (clean === "/officer/revenue") {
    return { tab: "demo", role: "officer", dept: "revenue", focusLab: false };
  }
  if (clean === "/officer/rti") {
    return { tab: "demo", role: "officer", dept: "rti", focusLab: false };
  }
  if (clean === "/officer/land") {
    return { tab: "demo", role: "officer", dept: "land", focusLab: false };
  }
  if (clean === "/audit") {
    return { tab: "monitors", role: "auditor", dept: null, focusLab: false };
  }
  if (clean === "/lab") {
    return { tab: "monitors", role: "auditor", dept: null, focusLab: true };
  }
  return { tab: "verify", role: "citizen", dept: null, focusLab: false };
}

function routeToHash(tab: AppTab, dept: DeptSection | null, focusLab = false): string {
  if (tab === "demo") {
    return `#/officer/${dept ?? "revenue"}`;
  }
  if (tab === "monitors") {
    return focusLab ? "#/lab" : "#/audit";
  }
  return "#/verify";
}

const TEXT_SCALE_KEY = "btl_text_scale";
const HIGH_CONTRAST_KEY = "btl_high_contrast";

function readInitialTextScale(): TextScale {
  try {
    const raw = window.localStorage.getItem(TEXT_SCALE_KEY);
    if (raw === "14" || raw === "16" || raw === "18") {
      return Number(raw) as TextScale;
    }
  } catch {
    // Ignore storage access errors in restricted/private contexts
  }
  return 16;
}

function readInitialContrast(): boolean {
  try {
    return window.localStorage.getItem(HIGH_CONTRAST_KEY) === "high";
  } catch {
    return false;
  }
}

export const App: React.FC = () => {
  const initialRoute =
    typeof window !== "undefined" ? parseHashRoute(window.location.hash) : parseHashRoute("");
  const [activeTab, setActiveTab] = useState<AppTab>(initialRoute.tab);
  const [activeRole, setActiveRole] = useState<WorkspaceRole>(initialRoute.role);
  const [focusedDept, setFocusedDept] = useState<DeptSection | null>(initialRoute.dept);
  const [focusLab, setFocusLab] = useState<boolean>(initialRoute.focusLab);
  const [pendingLookupRef, setPendingLookupRef] = useState<string | null>(null);
  const [pendingLookupEventId, setPendingLookupEventId] = useState<string | null>(null);
  const [pendingBundleJson, setPendingBundleJson] = useState<string | null>(null);
  const [aboutOpen, setAboutOpen] = useState(false);
  const [textScale, setTextScale] = useState<TextScale>(readInitialTextScale);
  const [highContrast, setHighContrast] = useState<boolean>(readInitialContrast);
  const {
    status: connectivity,
    isConnected,
    reportFetchFailure,
  } = useLogConnectivity();

  const navigate = (tab: AppTab, dept: DeptSection | null = null, lab = false) => {
    const nextRole: WorkspaceRole =
      tab === "demo" ? "officer" : tab === "monitors" ? "auditor" : "citizen";
    setActiveTab(tab);
    setActiveRole(nextRole);
    setFocusedDept(dept);
    setFocusLab(lab);
    if (typeof window !== "undefined") {
      const targetHash = routeToHash(tab, dept, lab);
      if (window.location.hash !== targetHash) {
        window.location.hash = targetHash;
      }
      if (!lab && typeof window.scrollTo === "function") {
        window.scrollTo({ top: 0, behavior: "smooth" });
      }
    }
  };

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onHashChange = () => {
      const next = parseHashRoute(window.location.hash);
      setActiveTab(next.tab);
      setActiveRole(next.role);
      setFocusedDept(next.dept);
      setFocusLab(next.focusLab);
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    document.documentElement.style.fontSize = `${textScale}px`;
    try {
      window.localStorage.setItem(TEXT_SCALE_KEY, String(textScale));
    } catch {
      // Safe fallback
    }
  }, [textScale]);

  useEffect(() => {
    if (highContrast) {
      document.documentElement.setAttribute("data-contrast", "high");
    } else {
      document.documentElement.removeAttribute("data-contrast");
    }
    try {
      window.localStorage.setItem(HIGH_CONTRAST_KEY, highContrast ? "high" : "normal");
    } catch {
      // Safe fallback
    }
  }, [highContrast]);

  useEffect(() => {
    if ("serviceWorker" in navigator && import.meta.env.PROD) {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => {
        // Offline verification still works in-memory if SW registration is unavailable
      });
    }
  }, []);

  const handleSelectScenario = (dept: DeptSection) => {
    navigate("demo", dept, false);
  };

  const handleVerifyBundleFromManage = (json: string) => {
    setPendingBundleJson(json);
    navigate("verify", null, false);
  };

  const handleWalkthrough = (target: WalkthroughTarget) => {
    if (target === "verify") navigate("verify", null, false);
    else if (target === "officer-revenue") navigate("demo", "revenue", false);
    else if (target === "officer-rti") navigate("demo", "rti", false);
    else if (target === "officer-land") navigate("demo", "land", false);
    else if (target === "lab") navigate("monitors", null, true);
    else if (target === "audit-limits") {
      navigate("monitors", null, false);
      setAboutOpen(true);
    }
  };

  return (
    <>
      <AppShell
        activeTab={activeTab}
        onSelectTab={(tab) => navigate(tab, tab === "demo" ? "revenue" : null, false)}
        activeRole={activeRole}
        onSelectRole={(role) => {
          if (role === "citizen") navigate("verify", null, false);
          else if (role === "officer") navigate("demo", focusedDept ?? "revenue", false);
          else navigate("monitors", null, false);
        }}
        isOnline={isConnected}
        connectivity={connectivity}
        textScale={textScale}
        onChangeTextScale={setTextScale}
        highContrast={highContrast}
        onToggleHighContrast={() => setHighContrast((prev) => !prev)}
        onOpenAboutLimits={() => setAboutOpen(true)}
      >
        <div key={activeTab} className="btl-reveal">
          {activeTab === "verify" && (
            <VerifierView
              isOnline={isConnected}
              onOpenAboutLimits={() => setAboutOpen(true)}
              onSelectScenario={handleSelectScenario}
              onGoToManage={() => handleSelectScenario("revenue")}
              onNetworkFailure={reportFetchFailure}
              initialBundleJson={pendingBundleJson}
              onConsumeInitialBundle={() => setPendingBundleJson(null)}
            />
          )}
          {activeTab === "demo" && (
            <DemoConsoleView
              isOnline={isConnected}
              focusSection={focusedDept}
              initialLookupRef={pendingLookupRef}
              initialLookupEventId={pendingLookupEventId}
              onConsumeInitialLookup={() => {
                setPendingLookupRef(null);
                setPendingLookupEventId(null);
              }}
              onVerifyBundle={handleVerifyBundleFromManage}
            />
          )}
          {activeTab === "monitors" && (
            <MonitorsView
              focusLab={focusLab}
              onInspectProof={(eventId, recordRef) => {
                setPendingLookupEventId(eventId);
                setPendingLookupRef(recordRef);
                navigate("demo", null, false);
              }}
            />
          )}
        </div>
      </AppShell>

      <JudgeWalkthrough onNavigate={handleWalkthrough} />
      <AboutLimitsModal open={aboutOpen} onClose={() => setAboutOpen(false)} />
    </>
  );
};
export default App;

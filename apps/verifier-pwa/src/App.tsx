import React, { useEffect, useState } from "react";
import { AboutLimitsModal } from "./components/AboutLimitsModal";
import { AppShell, type AppTab, type TextScale } from "./components/AppShell";
import { DemoConsoleView, type DeptSection } from "./components/DemoConsoleView";
import { MonitorsView } from "./components/MonitorsView";
import { VerifierView } from "./components/VerifierView";
import { useLogConnectivity } from "./hooks/useLogConnectivity";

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
  const [activeTab, setActiveTab] = useState<AppTab>("verify");
  const [focusedDept, setFocusedDept] = useState<DeptSection | null>(null);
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
    setFocusedDept(dept);
    setActiveTab("demo");
    if (typeof window !== "undefined" && typeof window.scrollTo === "function") {
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  };

  const handleVerifyBundleFromManage = (json: string) => {
    setPendingBundleJson(json);
    setActiveTab("verify");
    if (typeof window !== "undefined" && typeof window.scrollTo === "function") {
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  };

  return (
    <>
      <AppShell
        activeTab={activeTab}
        onSelectTab={(tab) => {
          setActiveTab(tab);
          if (tab !== "demo") setFocusedDept(null);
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
              onInspectProof={(eventId, recordRef) => {
                setPendingLookupEventId(eventId);
                setPendingLookupRef(recordRef);
                setFocusedDept(null);
                setActiveTab("demo");
                if (typeof window !== "undefined" && typeof window.scrollTo === "function") {
                  window.scrollTo({ top: 0, behavior: "smooth" });
                }
              }}
            />
          )}
        </div>
      </AppShell>

      <AboutLimitsModal open={aboutOpen} onClose={() => setAboutOpen(false)} />
    </>
  );
};
export default App;

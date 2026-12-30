import React, { useEffect, useState } from "react";
import { AboutLimitsModal } from "./components/AboutLimitsModal";
import { AppShell, type AppTab, type TextScale } from "./components/AppShell";
import { DemoConsoleView, type DeptSection } from "./components/DemoConsoleView";
import { MonitorsView } from "./components/MonitorsView";
import { VerifierView } from "./components/VerifierView";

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
  const [aboutOpen, setAboutOpen] = useState(false);
  const [textScale, setTextScale] = useState<TextScale>(readInitialTextScale);
  const [highContrast, setHighContrast] = useState<boolean>(readInitialContrast);
  const [isOnline, setIsOnline] = useState<boolean>(
    typeof navigator !== "undefined" ? navigator.onLine : true
  );

  useEffect(() => {
    const handleOnline = () => setIsOnline(true);
    const handleOffline = () => setIsOnline(false);
    window.addEventListener("online", handleOnline);
    window.addEventListener("offline", handleOffline);
    return () => {
      window.removeEventListener("online", handleOnline);
      window.removeEventListener("offline", handleOffline);
    };
  }, []);

  useEffect(() => {
    document.documentElement.style.fontSize = `${textScale}px`;
    try {
      window.localStorage.setItem(TEXT_SCALE_KEY, String(textScale));
    } catch {
      // Safe fallback when localStorage is unavailable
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
      // Safe fallback when localStorage is unavailable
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
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  return (
    <>
      <AppShell
        activeTab={activeTab}
        onSelectTab={(tab) => {
          setActiveTab(tab);
          if (tab !== "demo") setFocusedDept(null);
        }}
        isOnline={isOnline}
        textScale={textScale}
        onChangeTextScale={setTextScale}
        highContrast={highContrast}
        onToggleHighContrast={() => setHighContrast((prev) => !prev)}
        onOpenAboutLimits={() => setAboutOpen(true)}
      >
        {activeTab === "verify" && (
          <VerifierView
            isOnline={isOnline}
            onOpenAboutLimits={() => setAboutOpen(true)}
            onSelectScenario={handleSelectScenario}
          />
        )}
        {activeTab === "demo" && (
          <DemoConsoleView isOnline={isOnline} focusSection={focusedDept} />
        )}
        {activeTab === "monitors" && <MonitorsView />}
      </AppShell>

      <AboutLimitsModal open={aboutOpen} onClose={() => setAboutOpen(false)} />
    </>
  );
};
export default App;

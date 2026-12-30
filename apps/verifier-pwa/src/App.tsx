import React, { useEffect, useState } from "react";
import { AppShell, type AppTab } from "./components/AppShell";
import { DemoConsoleView } from "./components/DemoConsoleView";
import { LimitsBanner } from "./components/LimitsBanner";
import { MonitorsView } from "./components/MonitorsView";
import { VerifierView } from "./components/VerifierView";

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<AppTab>("verify");
  const [isOnline, setIsOnline] = useState<boolean>(
    typeof navigator !== "undefined" ? navigator.onLine : true
  );
  const [swReady, setSwReady] = useState(false);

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
    if ("serviceWorker" in navigator && import.meta.env.PROD) {
      navigator.serviceWorker
        .register("/sw.js", { scope: "/" })
        .then(() => setSwReady(true))
        .catch(() => setSwReady(false));
    }
  }, []);

  return (
    <AppShell
      activeTab={activeTab}
      onSelectTab={setActiveTab}
      isOnline={isOnline}
      swReady={swReady}
    >
      {activeTab === "verify" && <VerifierView isOnline={isOnline} />}
      {activeTab === "demo" && <DemoConsoleView isOnline={isOnline} />}
      {activeTab === "monitors" && <MonitorsView />}
      {activeTab === "limits" && <LimitsBanner />}
    </AppShell>
  );
};
export default App;

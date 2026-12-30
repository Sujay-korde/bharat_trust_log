import { useCallback, useEffect, useRef, useState } from "react";

export type ConnectivityState = "connected" | "degraded" | "offline";

const READYZ_PROBE_PATH = "/api/btl/readyz";
const PROBE_TIMEOUT_MS = 3000;
const PROBE_INTERVAL_MS = 30000;

function readNavigatorOnline(): boolean {
  return typeof navigator !== "undefined" ? navigator.onLine : true;
}

export function useLogConnectivity() {
  const [status, setStatus] = useState<ConnectivityState>(() =>
    readNavigatorOnline() ? "degraded" : "offline"
  );
  const mountedRef = useRef(true);

  const probe = useCallback(async () => {
    if (!readNavigatorOnline()) {
      if (mountedRef.current) setStatus("offline");
      return;
    }
    const controller =
      typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = controller
      ? window.setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS)
      : null;
    try {
      const res = await fetch(READYZ_PROBE_PATH, {
        method: "GET",
        cache: "no-store",
        ...(controller ? { signal: controller.signal } : {}),
      });
      if (!mountedRef.current) return;
      if (!readNavigatorOnline()) {
        setStatus("offline");
      } else {
        setStatus(res.ok ? "connected" : "degraded");
      }
    } catch {
      if (!mountedRef.current) return;
      setStatus(readNavigatorOnline() ? "degraded" : "offline");
    } finally {
      if (timer !== null) window.clearTimeout(timer);
    }
  }, []);

  const reportFetchFailure = useCallback(() => {
    if (!mountedRef.current) return;
    setStatus(readNavigatorOnline() ? "degraded" : "offline");
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    void probe();

    const handleOnline = () => {
      void probe();
    };
    const handleOffline = () => {
      if (mountedRef.current) setStatus("offline");
    };

    window.addEventListener("online", handleOnline);
    window.addEventListener("offline", handleOffline);
    const interval = window.setInterval(() => {
      if (typeof document === "undefined" || document.visibilityState !== "hidden") {
        void probe();
      }
    }, PROBE_INTERVAL_MS);

    return () => {
      mountedRef.current = false;
      window.removeEventListener("online", handleOnline);
      window.removeEventListener("offline", handleOffline);
      window.clearInterval(interval);
    };
  }, [probe]);

  return {
    status,
    isConnected: status === "connected",
    recheck: probe,
    reportFetchFailure,
  };
}

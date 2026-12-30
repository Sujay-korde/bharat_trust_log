import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MonitorsView } from "../components/MonitorsView";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Stage E4.3 — Oversight Monitors Fail-Safe", () => {
  it("displays DEGRADED (Unreachable) and never '0 recorded alerts' when monitors fail", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new TypeError("Failed to fetch"));

    render(<MonitorsView />);

    const badges = await screen.findAllByText("DEGRADED (Unreachable)");
    expect(badges).toHaveLength(2);
    expect(screen.queryByText(/0 recorded alerts/i)).not.toBeInTheDocument();
  });

  it("renders alert codes clearly when monitor returns alerts", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/monitor/v1/status")) {
        return new Response(JSON.stringify({ state: "ALERTS" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(
        JSON.stringify({
          count: 1,
          alerts: [
            {
              alert_id: "al-1",
              alert_code: url.includes("/api/lm") ? "split_view_detected" : "RTI_overdue_30d",
              summary: url.includes("/api/lm") ? "Synthetic split-view alert" : "Synthetic RTI alert",
              detected_at_utc: "2026-12-30T11:00:00Z",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    });

    render(<MonitorsView />);

    expect(await screen.findByText(/Synthetic RTI alert/i)).toBeInTheDocument();
    expect(await screen.findByText(/Synthetic split-view alert/i)).toBeInTheDocument();
    expect(await screen.findAllByText("RTI_overdue_30d")).toHaveLength(2);
    expect(await screen.findAllByText("split_view_detected")).toHaveLength(2);
  });
});

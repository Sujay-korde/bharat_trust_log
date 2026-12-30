import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MonitorsView } from "../components/MonitorsView";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Audit — Oversight Monitors Fail-Safe", () => {
  it("displays Unavailable — Cannot check alerts and never '0 alerts' or 'All clean' when monitors fail", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new TypeError("Failed to fetch"));

    render(<MonitorsView />);

    await waitFor(() => {
      expect(screen.getAllByRole("alert")).toHaveLength(2);
    });
    expect(screen.getAllByText("Unavailable — Cannot check alerts").length).toBeGreaterThanOrEqual(
      2
    );
    expect(screen.queryByText(/0 alerts/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/All clean/i)).not.toBeInTheDocument();
  });

  it("renders human-readable alert pills, mismatch_summary, and raw codes inside Technical Details", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/attack-lab/status")) {
        return new Response(JSON.stringify({ enabled: false }), { status: 403 });
      }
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
              severity: url.includes("/api/lm") ? "CRITICAL" : "MEDIUM",
              mismatch_summary: url.includes("/api/lm")
                ? "Synthetic split-view alert"
                : "Synthetic RTI alert",
              created_at_utc: "2026-12-30T11:00:00Z",
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    });

    render(<MonitorsView />);

    expect(await screen.findByText(/Synthetic RTI alert/i)).toBeInTheDocument();
    expect(await screen.findByText(/Synthetic split-view alert/i)).toBeInTheDocument();
    expect(await screen.findAllByText("RTI overdue (>30d)")).toHaveLength(2); // pill + legend
    expect(await screen.findAllByText("Conflicting log versions")).toHaveLength(2); // pill + legend
    expect(screen.queryByText("RTI_overdue_30d")).not.toBeInTheDocument();
    expect(screen.queryByText("split_view_detected")).not.toBeInTheDocument();
  });
});

import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MonitorsView } from "../components/MonitorsView";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Audit Ledger — Oversight Monitors Fail-Safe", () => {
  it("displays Unavailable — Cannot check alerts and never '0 alerts' or 'All clean' when monitors fail", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new TypeError("Failed to fetch"));

    render(<MonitorsView />);

    await waitFor(() => {
      expect(screen.getAllByRole("alert").length).toBeGreaterThanOrEqual(1);
    });
    expect(screen.getAllByText("Unavailable — Cannot check alerts").length).toBeGreaterThanOrEqual(
      1
    );
    expect(screen.queryByText(/0 alerts/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/All clean/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/All records match/i)).not.toBeInTheDocument();
  });

  it("renders human-readable alert summaries and keeps raw enum codes inside Technical Details", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/attack-lab/status")) {
        return new Response(JSON.stringify({ enabled: false }), { status: 403 });
      }
      if (url.includes("/v1/entries")) {
        return new Response(JSON.stringify({ start: 0, end: 499, count: 0, entries: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("/v1/checkpoints/latest")) {
        return new Response(JSON.stringify({ tree_size: 0, cosignatures: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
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
    expect(await screen.findByText("RTI overdue (>30d)")).toBeInTheDocument();
    expect(await screen.findByText("Conflicting log versions")).toBeInTheDocument();
    expect(screen.queryByText("RTI_overdue_30d")).not.toBeInTheDocument();
    expect(screen.queryByText("split_view_detected")).not.toBeInTheDocument();
  });
});

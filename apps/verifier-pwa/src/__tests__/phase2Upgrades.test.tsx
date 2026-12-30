import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { DemoConsoleView } from "../components/DemoConsoleView";
import { MonitorsView } from "../components/MonitorsView";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Phase 2 — Live Multi-Dept Workflows, Attack Lab & Rich Audit Cards", () => {
  it("Audit cards map mismatch_summary, severity, elapsed_days, Inspect Proof, hide raw enum behind Technical Details, and strip ports", async () => {
    const onInspectProof = vi.fn();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/attack-lab/status")) {
        return new Response(
          JSON.stringify({ enabled: true, mode: "sandboxed_synthetic_drill", drills: [] }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/monitor/v1/status")) {
        return new Response(JSON.stringify({ status: "ALERTS" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("/api/rm/monitor/v1/alerts")) {
        return new Response(
          JSON.stringify({
            count: 1,
            alerts: [
              {
                alert_id: "alt-rti-03",
                alert_code: "RTI_overdue_30d",
                severity: "MEDIUM",
                org_id: "mh-rti-demo",
                record_ref: "urn:btl:seed:rti-03",
                event_id: "evt-seed-rti-03-rcv",
                leaf_index: 12,
                mismatch_summary:
                  "Elapsed 45 days since logged RTI receipt with no logged response.",
                evidence: { elapsed_days: 45 },
                created_at_utc: "2026-12-30T11:00:00Z",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({ count: 0, alerts: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    render(<MonitorsView onInspectProof={onInspectProof} />);

    // Real mismatch_summary, severity badge, and elapsed_days rendered
    expect(
      await screen.findByText(/Elapsed 45 days since logged RTI receipt/i)
    ).toBeInTheDocument();
    expect(screen.getByText("MEDIUM")).toBeInTheDocument();
    expect(screen.getByText(/45 days elapsed — 30-day statutory reference/i)).toBeInTheDocument();

    // Raw enum code hidden until Technical Details is expanded
    expect(screen.queryByText("RTI_overdue_30d")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Technical Details/i }));
    expect(screen.getByText("RTI_overdue_30d")).toBeInTheDocument();

    // Inspect Proof jump button invokes callback with event_id and record_ref
    fireEvent.click(screen.getByRole("button", { name: /Inspect Proof/i }));
    expect(onInspectProof).toHaveBeenCalledWith("evt-seed-rti-03-rcv", "urn:btl:seed:rti-03");

    // Zero hardcoded internal port numbers in user-facing text
    expect(document.body.textContent).not.toMatch(/\b(8301|8302|8201|8202|8203|8000)\b/);
  });

  it("Insider Attack Lab displays sandbox badge and renders 4-column proof card from real endpoint", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/dept/attack-lab/status")) {
        return new Response(
          JSON.stringify({
            enabled: true,
            mode: "sandboxed_synthetic_drill",
            drills: [
              {
                drill_id: "single_key_forgery",
                title: "Unilateral 1-Key / Same-Key Forgery",
                expected_proof: "HTTP 422 INVALID_SIGNATURES",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/dept/attack-lab/drills/single_key_forgery") && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            drill_id: "single_key_forgery",
            title: "Unilateral 1-Key / Same-Key Forgery",
            passed: true,
            http_status: 422,
            error_code: "INVALID_SIGNATURES",
            attack_attempted: "Single preparer attempts unilateral issue.",
            legacy_blind_spot: "Shared admin credentials allow silent insert.",
            btl_response: "Rejected with HTTP 422 before appending leaf.",
            proof: { one_key_http: 422, leaves_appended: 0 },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/monitor/v1/status")) {
        return new Response(JSON.stringify({ status: "OK" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ count: 0, alerts: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    render(<MonitorsView />);

    expect(
      await screen.findByText(/SANDBOXED SYNTHETIC DRILL — GATED BY BTL_ENABLE_ATTACK_LAB=1/i)
    ).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: /Run Drill/i }));

    const card = await screen.findByTestId("attack-lab-result-single_key_forgery");
    expect(within(card).getByText("Attack Attempted")).toBeInTheDocument();
    expect(within(card).getByText("Legacy Portal Blind Spot")).toBeInTheDocument();
    expect(within(card).getByText("BTL Cryptographic Response")).toBeInTheDocument();
    expect(within(card).getByText(/Exact HTTP \/ Alert Proof/i)).toBeInTheDocument();
    expect(within(card).getByText(/INVALID_SIGNATURES/i)).toBeInTheDocument();
  });

  it("DemoConsoleView wires Land negative 409 buttons, RTI overdue jump, Dual-Sign handoff, and 3 non-overlapping lookup tabs", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/dept/land/register")) {
        return new Response(
          JSON.stringify({
            record_ref: "urn:btl:land:live-1",
            event_id: "evt-land-reg",
            workflow_status: "Registered",
            roles_signed: ["service"],
          }),
          { status: 202, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/dept/land/initiate")) {
        return new Response(
          JSON.stringify({
            record_ref: "urn:btl:land:live-1",
            event_id: "evt-land-ini",
            workflow_status: "Mutation Initiated",
            roles_signed: ["service"],
          }),
          { status: 202, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/dept/land/certify") && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            error_code: "INVALID_TRANSITION",
            message: "Requested event is not a valid transition from current state.",
          }),
          { status: 409, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("/api/btl/v1/records/urn%3Abtl%3Aseed%3Arti-03/history")) {
        return new Response(
          JSON.stringify({
            record_ref: "urn:btl:seed:rti-03",
            current_state: "Application Received",
            rti_overdue_30d: true,
            versions: [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("/api/btl/v1/proofs/evt-test-1")) {
        return new Response(JSON.stringify({ event_id: "evt-test-1", leaf_index: 3 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({}), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    render(<DemoConsoleView isOnline={true} />);

    // Workflow-inspired synthetic labels visible
    expect(screen.getAllByText(/workflow-inspired synthetic model/i).length).toBeGreaterThanOrEqual(
      3
    );

    // Zero hardcoded internal port numbers
    expect(document.body.textContent).not.toMatch(/\b(8201|8202|8203|8000|8301|8302)\b/);

    // Land: Register -> Initiate -> Try Certifying Before Notice (real HTTP 409)
    fireEvent.click(screen.getByRole("button", { name: /^Register Deed$/i }));
    await screen.findByText(/urn:btl:land:live-1/);
    fireEvent.click(screen.getByRole("button", { name: /^Initiate Mutation$/i }));
    await waitFor(() =>
      expect(fetchMock.mock.calls.some((c) => String(c[0]).endsWith("/dept/land/initiate"))).toBe(
        true
      )
    );
    fireEvent.click(screen.getByRole("button", { name: /Try Certifying Before Notice/i }));
    expect(await screen.findByTestId("land-negative-result")).toHaveTextContent(/409/);
    expect(screen.getByTestId("land-negative-result")).toHaveTextContent(/INVALID_TRANSITION/);

    // RTI: 1-click jump to seeded overdue case urn:btl:seed:rti-03 populates Record History tab
    fireEvent.click(screen.getByRole("button", { name: /Inspect overdue urn:btl:seed:rti-03/i }));
    const histPanel = await screen.findByTestId("lookup-panel-history");
    expect(histPanel).toHaveTextContent("urn:btl:seed:rti-03");

    // 3 non-overlapping tabs: Record History | Log Proof | Proof File (DM-12)
    const tablist = screen.getByRole("tablist", { name: /Proof and history lookup tabs/i });
    expect(within(tablist).getByRole("tab", { name: /Record History/i })).toBeInTheDocument();
    expect(within(tablist).getByRole("tab", { name: /Log Proof/i })).toBeInTheDocument();
    expect(within(tablist).getByRole("tab", { name: /Proof File \(DM-12\)/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Download \.json/i })).toBeInTheDocument();

    // Switching to Log Proof tab hides History panel without overlap
    fireEvent.click(within(tablist).getByRole("tab", { name: /Log Proof/i }));
    expect(screen.queryByTestId("lookup-panel-history")).not.toBeInTheDocument();
  });

  it("landing page scenario cards jump straight to that department's filtered live workflow", async () => {
    render(<App />);
    const landCardBtn = screen.getByRole("button", { name: /Land Mutations/i });
    fireEvent.click(landCardBtn);

    // Jumps straight to Land live interactive workflow
    expect(await screen.findByRole("button", { name: /Try Certifying Before Notice/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Try Duplicate Active Parcel/i })).toBeInTheDocument();
  });
});

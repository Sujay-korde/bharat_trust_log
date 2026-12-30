import {
  act,
  fireEvent,
  render,
  renderHook,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppShell } from "../components/AppShell";
import { OnlineRefreshPanel } from "../components/OnlineRefreshPanel";
import { VerifierView } from "../components/VerifierView";
import { useLogConnectivity } from "../hooks/useLogConnectivity";
import { GOLDEN_TIMESTAMP_UNIX, GOLDEN_VC_DOCUMENT } from "../samples/goldenSamples";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Phase 1 Podium Upgrades", () => {
  it("produces 4 distinct verdicts/reason codes and renders pass/fail/warn icons in Not Verified checklist", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    render(<VerifierView isOnline={false} referenceNowSec={GOLDEN_TIMESTAMP_UNIX + 300} />);

    // 1. Valid Certificate -> MATCH_BOUNDED
    fireEvent.click(screen.getByRole("button", { name: /^Valid Certificate$/i }));
    let card = await screen.findByTestId("verification-result-card");
    expect(card).toHaveAttribute("data-verdict", "MATCH_BOUNDED");

    // 2. Tampered -> VC_PROOF_INVALID
    fireEvent.click(screen.getByRole("button", { name: /^Tampered$/i }));
    await waitFor(() => {
      card = screen.getByTestId("verification-result-card");
      expect(card).toHaveAttribute("data-verdict", "NOT_VERIFIED");
    });
    expect(within(card).getAllByTestId("check-icon-pass").length).toBeGreaterThanOrEqual(3);
    expect(within(card).getAllByTestId("check-icon-fail").length).toBeGreaterThanOrEqual(1);
    fireEvent.click(within(card).getByRole("button", { name: /Technical Proof Details/i }));
    expect(card.textContent).toMatch(/VC_PROOF_INVALID|COMMITMENT_MISMATCH/);

    // 3. Missing Proof -> MISSING_INCLUSION_PROOF (NOT VC_PROOF_INVALID)
    fireEvent.click(screen.getByRole("button", { name: /^Missing Proof$/i }));
    await waitFor(() => {
      card = screen.getByTestId("verification-result-card");
      expect(card.textContent).toMatch(/MISSING_INCLUSION_PROOF|INCLUSION_PROOF_INVALID/);
    });
    expect(card.textContent).not.toMatch(/Reason Code:\s*VC_PROOF_INVALID/);

    // 4. Insufficient Witnesses -> WITNESS_QUORUM_NOT_MET (NOT VC_PROOF_INVALID)
    fireEvent.click(screen.getByRole("button", { name: /^Insufficient Witnesses$/i }));
    await waitFor(() => {
      card = screen.getByTestId("verification-result-card");
      expect(card.textContent).toMatch(/WITNESS_QUORUM_NOT_MET/);
    });
    expect(card.textContent).not.toMatch(/Reason Code:\s*VC_PROOF_INVALID/);
    expect(within(card).getAllByTestId("check-icon-pass").length).toBeGreaterThanOrEqual(5);
    expect(within(card).getAllByTestId("check-icon-fail")).toHaveLength(1);

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("skips guaranteed-404 fetch on golden test vector and offers 1-click seeded record lookup", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("urn%3Abtl%3Aseed%3Arev-01/history")) {
        return new Response(
          JSON.stringify({
            record_ref: "urn:btl:seed:rev-01",
            domain: "certificate",
            current_state: "Reinstated",
            version: 4,
            dispute_state: "No Dispute",
            objection_flag: false,
            coverage_start_date: "2026-12-30",
            suspect: false,
            rti_overdue_30d: false,
            versions: [
              {
                leaf_index: 0,
                event_id: "evt-seed-rev-01-v1",
                event_type: "gov.record.issued",
                version_state: "Superseded",
                submission_class: "NORMAL",
                decision_time: "2026-12-30T10:00:00Z",
                submission_time: "2026-12-30T10:00:00Z",
                accepted_at: "2026-12-30T10:00:00Z",
                coverage_start_date: "2026-12-30",
                suspect: false,
              },
            ],
            disputes: [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/api/btl/v1/checkpoints/latest")) {
        return new Response(
          JSON.stringify({
            tree_size: 12,
            root_hash_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            timestamp: GOLDEN_TIMESTAMP_UNIX + 600,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    });

    render(<VerifierView isOnline={true} />);

    fireEvent.click(screen.getByRole("button", { name: /^Valid Certificate$/i }));
    await screen.findByTestId("verification-result-card");

    expect(
      screen.getByText(/Standalone test vector — not seeded on the live demo log/i)
    ).toBeInTheDocument();
    expect(fetchSpy).not.toHaveBeenCalled();

    // 1-click button checks seeded Revenue record urn:btl:seed:rev-01
    fireEvent.click(screen.getByRole("button", { name: /urn:btl:seed:rev-01/i }));
    await screen.findByTestId("online-lineage-panel");
    expect(screen.getByTestId("online-current-state")).toHaveTextContent("Reinstated");
    expect(String(fetchSpy.mock.calls[0]?.[0])).toContain("urn%3Abtl%3Aseed%3Arev-01/history");
  });

  it("handles real 404 cleanly for live issued bundles in OnlineRefreshPanel", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ detail: "Not found" }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      })
    );
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    render(
      <OnlineRefreshPanel
        recordRef="urn:btl:live:missing-99"
        isOnline={true}
        isSampleTestVector={false}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: /Check Latest Status Online/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/not found/i);
    expect(errSpy).not.toHaveBeenCalled();
  });

  it("discloses pinned fixture clock and updates Checkpoint Age card when simulating stale", async () => {
    render(<VerifierView isOnline={false} />);

    fireEvent.click(screen.getByRole("button", { name: /^Valid Certificate$/i }));
    const card = await screen.findByTestId("verification-result-card");
    expect(card).toHaveTextContent("0.1h old (pinned fixture clock)");
    expect(card).toHaveTextContent("2026-12-30T10:40:00Z");

    fireEvent.click(screen.getByLabelText(/Simulate stale checkpoint/i));
    await waitFor(() => {
      expect(card).toHaveAttribute("data-verdict", "MATCH_STALE");
    });
    expect(card).toHaveTextContent("Simulated: >24h old (threshold: 24h)");
    expect(card).toHaveTextContent("Actual age: 0.1h");
  });

  it("supports client-side document attachment for BTL:v1 match and fail-closed mismatch", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    render(<VerifierView isOnline={false} referenceNowSec={GOLDEN_TIMESTAMP_UNIX + 300} />);

    fireEvent.click(screen.getByRole("button", { name: /^Valid Certificate$/i }));
    await screen.findByTestId("verification-result-card");

    const docInput = screen.getByLabelText(/Attach Record File/i);

    // Matching VC document JSON -> Emerald Document Bytes Matched
    const validFile = new File([JSON.stringify(GOLDEN_VC_DOCUMENT, null, 2)], "vc-valid.json", {
      type: "application/json",
    });
    fireEvent.change(docInput, { target: { files: [validFile] } });

    expect(await screen.findByTestId("attached-doc-status")).toHaveTextContent(
      "Document Bytes Matched"
    );
    expect(screen.getByTestId("verification-result-card")).toHaveAttribute(
      "data-verdict",
      "MATCH_BOUNDED"
    );

    // Mismatched document JSON -> Crimson Document Bytes Mismatch + NOT_VERIFIED
    const tamperedDoc = {
      ...GOLDEN_VC_DOCUMENT,
      validFrom: "2027-01-01T00:00:00Z",
    };
    const badFile = new File([JSON.stringify(tamperedDoc)], "vc-tampered.json", {
      type: "application/json",
    });
    fireEvent.change(docInput, { target: { files: [badFile] } });

    await waitFor(() => {
      expect(screen.getByTestId("attached-doc-status")).toHaveTextContent(
        "Document Bytes Mismatch"
      );
      expect(screen.getByTestId("verification-result-card")).toHaveAttribute(
        "data-verdict",
        "NOT_VERIFIED"
      );
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("auto-scrolls and focuses the verdict heading on loadSample respecting reduced motion", async () => {
    const scrollMock = vi.fn();
    Element.prototype.scrollIntoView = scrollMock;

    const originalMatchMedia = window.matchMedia;
    window.matchMedia = vi.fn().mockImplementation((query: string) => ({
      matches: query === "(prefers-reduced-motion: reduce)",
      media: query,
      onchange: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })) as unknown as typeof window.matchMedia;

    try {
      render(<VerifierView isOnline={false} referenceNowSec={GOLDEN_TIMESTAMP_UNIX + 300} />);
      fireEvent.click(screen.getByRole("button", { name: /^Valid Certificate$/i }));

      const card = await screen.findByTestId("verification-result-card");
      const heading = within(card).getByRole("heading", { level: 2 });
      await waitFor(() => {
        expect(scrollMock).toHaveBeenCalledWith({ behavior: "auto", block: "nearest" });
        expect(heading).toHaveAttribute("tabindex", "-1");
        expect(document.activeElement).toBe(heading);
      });
    } finally {
      window.matchMedia = originalMatchMedia;
    }
  });

  it("reports truthful 3-state connectivity (Connected / Degraded / Offline) and exposes accessible mobile label", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("{}", { status: 200 }))
      .mockRejectedValueOnce(new TypeError("Failed to fetch"));

    const { result } = renderHook(() => useLogConnectivity());
    await waitFor(() => {
      expect(result.current.status).toBe("connected");
    });

    await act(async () => {
      await result.current.recheck();
    });
    await waitFor(() => {
      expect(result.current.status).toBe("degraded");
    });

    fireEvent(window, new Event("offline"));
    await waitFor(() => {
      expect(result.current.status).toBe("offline");
    });
    expect(fetchSpy).toHaveBeenCalledWith("/api/btl/readyz", expect.anything());

    render(
      <AppShell
        activeTab="verify"
        onSelectTab={vi.fn()}
        isOnline={false}
        connectivity="degraded"
        textScale={16}
        onChangeTextScale={vi.fn()}
        highContrast={false}
        onToggleHighContrast={vi.fn()}
        onOpenAboutLimits={vi.fn()}
      >
        <div>Body</div>
      </AppShell>
    );
    const pill = screen.getByTestId("network-mode-indicator");
    expect(pill).toHaveAttribute("aria-label", expect.stringMatching(/degraded/i));
    expect(pill).toHaveTextContent(/Degraded/i);
  });
});

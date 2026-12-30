import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { VerifierView } from "../components/VerifierView";
import {
  FAIL_CLOSED_HEADLINE,
  formatMandatoryOfflineWording,
  MATCH_BOUNDED_HEADLINE,
} from "../crypto/verifyBundle";
import { GOLDEN_TIMESTAMP_UNIX } from "../samples/goldenSamples";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Stage E4.2 — Offline-First Verifier UI (TEST-05, TEST-10, FS-12)", () => {
  it("TEST-05: verifies golden sample offline with 0 fetch() calls, exact wording, metadata, and limits", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    render(<VerifierView isOnline={false} referenceNowSec={GOLDEN_TIMESTAMP_UNIX + 600} />);

    fireEvent.click(screen.getByRole("button", { name: /Load Golden Sample Bundle/i }));

    const card = await screen.findByTestId("verification-result-card");
    expect(card).toHaveAttribute("data-verdict", "MATCH_BOUNDED");
    expect(screen.getByText(MATCH_BOUNDED_HEADLINE)).toBeInTheDocument();

    const expectedDate = new Date(GOLDEN_TIMESTAMP_UNIX * 1000)
      .toISOString()
      .replace(".000Z", "Z");
    expect(screen.getByTestId("mandatory-offline-wording")).toHaveTextContent(
      formatMandatoryOfflineWording(expectedDate)
    );

    // Required metadata & badges (scoped to ResultCard, not textarea JSON)
    const cardScope = within(card);
    expect(cardScope.getByText("NORMAL")).toBeInTheDocument();
    expect(cardScope.getByText("2026-12-30")).toBeInTheDocument();
    expect(cardScope.getByText("mh-revenue-demo")).toBeInTheDocument();
    expect(cardScope.getAllByText(/0\.2h old/i).length).toBeGreaterThanOrEqual(1);

    // Honest limits A02 / T14 / T15 / T17 / T18 displayed
    for (const code of ["A02", "T14", "T15", "T17", "T18"]) {
      expect(screen.getByText(code)).toBeInTheDocument();
    }

    // Never use forbidden absolute claims
    expect(card.textContent).not.toMatch(/tamper-proof|factually true|legally valid|genuine government record/i);

    // Strictly ZERO network calls during offline verification
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("TEST-10: fails closed with Crimson headline on tampered, missing-proof, and 1-of-3 witness bundles", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    render(<VerifierView isOnline={false} referenceNowSec={GOLDEN_TIMESTAMP_UNIX + 60} />);

    // 1. Tampered commitment
    fireEvent.click(screen.getByRole("button", { name: /Try Tampered Bundle/i }));
    let card = await screen.findByTestId("verification-result-card");
    expect(card).toHaveAttribute("data-verdict", "NOT_VERIFIED");
    expect(card).toHaveTextContent(FAIL_CLOSED_HEADLINE);

    // 2. Unlogged / missing proof
    fireEvent.click(screen.getByRole("button", { name: /Try Unlogged \/ Missing Proof/i }));
    await waitFor(() => {
      card = screen.getByTestId("verification-result-card");
      expect(card).toHaveAttribute("data-verdict", "NOT_VERIFIED");
      expect(card).toHaveTextContent(FAIL_CLOSED_HEADLINE);
    });

    // 3. Single witness (1-of-3) — fails closed (VC proof binds checkpoint cosigs, so operator sig check rejects too)
    fireEvent.click(screen.getByRole("button", { name: /Try 1-of-3 Witness Bundle/i }));
    await waitFor(() => {
      card = screen.getByTestId("verification-result-card");
      expect(card).toHaveAttribute("data-verdict", "NOT_VERIFIED");
      expect(card).toHaveTextContent(FAIL_CLOSED_HEADLINE);
      expect(card.textContent).toMatch(/WITNESS_QUORUM_NOT_MET|VC_PROOF_INVALID/);
    });

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("FS-12: stale checkpoint toggle shows amber warning, then online refresh surfaces Revoked lineage", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/api/btl/v1/records/") && url.endsWith("/history")) {
        return new Response(
          JSON.stringify({
            record_ref: "urn:btl:cert:e4-vector-01",
            domain: "certificate",
            current_state: "Revoked",
            version: 2,
            dispute_state: "Open",
            objection_flag: false,
            coverage_start_date: "2026-12-30",
            suspect: false,
            rti_overdue_30d: false,
            versions: [
              {
                leaf_index: 0,
                event_id: "evt-e4-vector-01",
                event_type: "gov.record.issued",
                version_state: "Superseded",
                submission_class: "NORMAL",
                decision_time: "2026-12-30T10:40:00Z",
                submission_time: "2026-12-30T10:40:00Z",
                accepted_at: "2026-12-30T10:40:00Z",
                coverage_start_date: "2026-12-30",
                suspect: false,
              },
              {
                leaf_index: 4,
                event_id: "evt-e4-vector-02",
                event_type: "gov.record.revoked",
                version_state: "Revoked",
                submission_class: "NORMAL",
                decision_time: "2026-12-31T08:00:00Z",
                submission_time: "2026-12-31T08:00:00Z",
                accepted_at: "2026-12-31T08:00:00Z",
                coverage_start_date: "2026-12-30",
                suspect: false,
              },
            ],
            disputes: [
              {
                leaf_index: 3,
                event_id: "evt-disp-01",
                event_type: "gov.record.dispute.raised",
                accepted_at: "2026-12-31T06:00:00Z",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.endsWith("/api/btl/v1/checkpoints/latest")) {
        return new Response(
          JSON.stringify({
            tree_size: 8,
            root_hash_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            timestamp: GOLDEN_TIMESTAMP_UNIX + 90000,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    });

    render(<VerifierView isOnline={true} referenceNowSec={GOLDEN_TIMESTAMP_UNIX + 300} />);

    // Load golden sample -> fresh bounded match (0 fetch calls)
    fireEvent.click(screen.getByRole("button", { name: /Load Golden Sample Bundle/i }));
    await screen.findByTestId("verification-result-card");
    expect(fetchSpy).not.toHaveBeenCalled();

    // Flip live stale checkpoint toggle -> amber warning without failing crypto (still 0 fetch calls)
    fireEvent.click(screen.getByLabelText(/Simulate Stale Checkpoint/i));
    await waitFor(() => {
      expect(screen.getByTestId("verification-result-card")).toHaveAttribute(
        "data-verdict",
        "MATCH_STALE"
      );
      expect(screen.getByTestId("stale-checkpoint-badge")).toBeInTheDocument();
    });
    expect(fetchSpy).not.toHaveBeenCalled();

    // User triggers online refresh -> surfaces Revoked + Superseded lineage + dispute
    fireEvent.click(screen.getByRole("button", { name: /Check Latest Status & Lineage Online/i }));
    await screen.findByTestId("online-lineage-panel");
    expect(screen.getByTestId("online-current-state")).toHaveTextContent("Revoked");
    expect(screen.getByText("Superseded")).toBeInTheDocument();
    expect(screen.getByText(/Dispute: Open/i)).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(String(fetchSpy.mock.calls[0]?.[0])).toContain("/api/btl/v1/records/");
    expect(String(fetchSpy.mock.calls[1]?.[0])).toBe("/api/btl/v1/checkpoints/latest");
  });

  it("E5.1 keyset-switch guard: golden sample shows amber badge and pasted JSON always resets to live pinnedKeys.json", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    render(<VerifierView isOnline={false} referenceNowSec={GOLDEN_TIMESTAMP_UNIX + 60} />);

    // Load golden sample -> unmistakable amber Test Vector Keyset badge appears
    fireEvent.click(screen.getByRole("button", { name: /Load Golden Sample Bundle/i }));
    await screen.findByTestId("verification-result-card");
    expect(screen.getByTestId("test-keyset-badge")).toHaveTextContent(
      "Test Vector Keyset — Not Live Trust Anchor"
    );
    expect(screen.getByTestId("result-test-keyset-badge")).toHaveTextContent(
      "Test Vector Keyset — Not Live Trust Anchor"
    );
    const keysetSelect = screen.getByLabelText(/Pinned keyset selection/i) as HTMLSelectElement;
    expect(keysetSelect.value).toBe("golden");

    // Capture the golden JSON, then paste it into the textarea -> MUST reset to "live" pinnedKeys.json
    const textarea = screen.getByLabelText(/Or paste DM-12 Proof Bundle JSON/i) as HTMLTextAreaElement;
    const goldenJson = textarea.value;
    fireEvent.change(textarea, { target: { value: goldenJson + " " } });
    expect(keysetSelect.value).toBe("live");
    expect(screen.queryByTestId("test-keyset-badge")).not.toBeInTheDocument();

    // Clicking Verify now verifies against LIVE pinnedKeys.json -> fails closed (NOT_VERIFIED)
    fireEvent.click(screen.getByRole("button", { name: /Verify Bundle Offline/i }));
    await waitFor(() => {
      const card = screen.getByTestId("verification-result-card");
      expect(card).toHaveAttribute("data-verdict", "NOT_VERIFIED");
      expect(card.textContent).toMatch(/VC_PROOF_INVALID|VC_SIGNER_NOT_PINNED|WITNESS_QUORUM_NOT_MET/);
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});

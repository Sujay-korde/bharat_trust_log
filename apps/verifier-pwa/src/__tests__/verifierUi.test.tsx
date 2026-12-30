import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { VerifierView } from "../components/VerifierView";
import { formatMandatoryOfflineWording } from "../crypto/verifyBundle";
import { I18nProvider } from "../i18n/I18nContext";
import { GOLDEN_TIMESTAMP_UNIX } from "../samples/goldenSamples";

afterEach(() => {
  vi.restoreAllMocks();
  document.documentElement.style.fontSize = "";
  document.documentElement.removeAttribute("data-contrast");
  try {
    window.localStorage.clear();
  } catch {
    // ignore
  }
});

describe("Offline-First Verifier UI (TEST-05, TEST-10, FS-12 & Redesign)", () => {
  it("TEST-05: verifies golden sample offline with 0 fetch() calls, exact wording, and key facts", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");

    render(<VerifierView isOnline={false} referenceNowSec={GOLDEN_TIMESTAMP_UNIX + 600} />);

    fireEvent.click(screen.getByRole("button", { name: /^Valid Certificate$/i }));

    const card = await screen.findByTestId("verification-result-card");
    expect(card).toHaveAttribute("data-verdict", "MATCH_BOUNDED");
    expect(screen.getByText("Verified (as of saved date)")).toBeInTheDocument();

    const expectedDate = new Date(GOLDEN_TIMESTAMP_UNIX * 1000)
      .toISOString()
      .replace(".000Z", "Z");
    expect(screen.getByTestId("mandatory-offline-wording")).toHaveTextContent(
      formatMandatoryOfflineWording(expectedDate)
    );

    const cardScope = within(card);
    expect(cardScope.getByText("On Time")).toBeInTheDocument();
    expect(cardScope.getAllByText("2026-12-30").length).toBeGreaterThanOrEqual(1);
    expect(cardScope.getByText("mh-revenue-demo")).toBeInTheDocument();
    expect(cardScope.getByText(/0\.2h old/i)).toBeInTheDocument();
    expect(cardScope.getByText(/2 of 3 verified/i)).toBeInTheDocument();

    // Never use forbidden absolute claims
    expect(card.textContent).not.toMatch(
      /tamper-proof|factually true|legally valid|genuine government record/i
    );

    // Strictly ZERO network calls during offline verification
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("TEST-10: fails closed with Crimson headline on tampered, missing-proof, and 1-of-3 witness bundles", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    render(<VerifierView isOnline={false} referenceNowSec={GOLDEN_TIMESTAMP_UNIX + 60} />);

    // 1. Tampered commitment
    fireEvent.click(screen.getByRole("button", { name: /^Tampered$/i }));
    let card = await screen.findByTestId("verification-result-card");
    expect(card).toHaveAttribute("data-verdict", "NOT_VERIFIED");
    expect(card).toHaveTextContent("Not Verified — Missing or Invalid Proof");

    // 2. Unlogged / missing proof
    fireEvent.click(screen.getByRole("button", { name: /^Missing Proof$/i }));
    await waitFor(() => {
      card = screen.getByTestId("verification-result-card");
      expect(card).toHaveAttribute("data-verdict", "NOT_VERIFIED");
      expect(card).toHaveTextContent("Not Verified — Missing or Invalid Proof");
    });

    // 3. Single witness (1-of-3) — fails closed; raw code preserved inside Technical Proof Details
    fireEvent.click(screen.getByRole("button", { name: /^Insufficient Witnesses$/i }));
    await waitFor(() => {
      card = screen.getByTestId("verification-result-card");
      expect(card).toHaveAttribute("data-verdict", "NOT_VERIFIED");
      expect(card).toHaveTextContent("Not Verified — Missing or Invalid Proof");
    });

    fireEvent.click(within(card).getByRole("button", { name: /Technical Proof Details/i }));
    expect(card.textContent).toMatch(/WITNESS_QUORUM_NOT_MET|VC_PROOF_INVALID/);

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

    fireEvent.click(screen.getByRole("button", { name: /^Valid Certificate$/i }));
    await screen.findByTestId("verification-result-card");
    expect(fetchSpy).not.toHaveBeenCalled();

    fireEvent.click(screen.getByLabelText(/Simulate stale checkpoint/i));
    await waitFor(() => {
      expect(screen.getByTestId("verification-result-card")).toHaveAttribute(
        "data-verdict",
        "MATCH_STALE"
      );
      expect(screen.getByTestId("stale-checkpoint-badge")).toBeInTheDocument();
    });
    expect(fetchSpy).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: /Inspect seeded record urn:btl:seed:rev-01/i }));
    await screen.findByTestId("online-lineage-panel");
    expect(screen.getByTestId("online-current-state")).toHaveTextContent("Revoked");
    expect(screen.getByText("Superseded")).toBeInTheDocument();
    expect(screen.getByText(/Dispute: Open/i)).toBeInTheDocument();
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(String(fetchSpy.mock.calls[0]?.[0])).toContain("/api/btl/v1/records/urn%3Abtl%3Aseed%3Arev-01/history");
    expect(String(fetchSpy.mock.calls[1]?.[0])).toBe("/api/btl/v1/checkpoints/latest");
  });

  it("E5.1 keyset-switch guard: golden sample shows amber badge and pasted JSON resets to live pinnedKeys.json", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    render(<VerifierView isOnline={false} referenceNowSec={GOLDEN_TIMESTAMP_UNIX + 60} />);

    // Load golden sample -> unmistakable amber Test Vector Keyset badge appears
    fireEvent.click(screen.getByRole("button", { name: /^Valid Certificate$/i }));
    await screen.findByTestId("verification-result-card");
    expect(screen.getByTestId("test-keyset-badge")).toHaveTextContent(
      "Test Vector Keyset — Not Live Trust Anchor"
    );
    expect(screen.getByTestId("result-test-keyset-badge")).toHaveTextContent(
      "Test Vector Keyset — Not Live Trust Anchor"
    );

    // Open collapsed Advanced disclosure
    fireEvent.click(screen.getByRole("button", { name: /Advanced: Paste JSON or Switch Keys/i }));
    const keysetSelect = screen.getByLabelText(/Pinned keyset selection/i) as HTMLSelectElement;
    expect(keysetSelect.value).toBe("golden");

    // Capture golden JSON and paste it back -> MUST reset to "live" pinnedKeys.json
    const textarea = screen.getByLabelText(/Paste Proof Bundle JSON/i) as HTMLTextAreaElement;
    const goldenJson = textarea.value;
    fireEvent.change(textarea, { target: { value: goldenJson + " " } });
    expect(keysetSelect.value).toBe("live");
    expect(screen.queryByTestId("test-keyset-badge")).not.toBeInTheDocument();

    // Clicking Verify now checks against LIVE pinnedKeys.json -> fails closed (NOT_VERIFIED)
    fireEvent.click(screen.getByRole("button", { name: /Verify Bundle Offline/i }));
    await waitFor(() => {
      const card = screen.getByTestId("verification-result-card");
      expect(card).toHaveAttribute("data-verdict", "NOT_VERIFIED");
    });

    const card = screen.getByTestId("verification-result-card");
    fireEvent.click(within(card).getByRole("button", { name: /Technical Proof Details/i }));
    expect(card.textContent).toMatch(/VC_PROOF_INVALID|VC_SIGNER_NOT_PINNED|WITNESS_QUORUM_NOT_MET/);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("supports Simple View | Technical View diagram toggles, A-/A/A+ scale, Contrast, and About & Limits modal", async () => {
    render(<App />);

    // Utility strip demo banner visible
    expect(screen.getByRole("banner")).toHaveTextContent(
      "SYNTHETIC DEMO ONLY — DO NOT SUBMIT REAL PII"
    );

    // Exactly 3 primary tabs in nav
    const nav = screen.getByRole("navigation", { name: "Primary" });
    expect(within(nav).getAllByRole("button")).toHaveLength(3);

    // Accessibility controls: A+, Contrast
    fireEvent.click(screen.getByRole("button", { name: "Increase text size" }));
    expect(document.documentElement.style.fontSize).toBe("18px");

    fireEvent.click(screen.getByRole("button", { name: "Contrast" }));
    expect(document.documentElement.getAttribute("data-contrast")).toBe("high");

    // Eraser diagram toggles switch between Simple and Technical View
    const verifyDiagramGroup = screen.getByRole("group", {
      name: "Verification diagram detail level",
    });
    fireEvent.click(within(verifyDiagramGroup).getByRole("button", { name: "Technical View" }));
    expect(screen.getByText(/RFC 9162 \+ C2SP v1\.1\.0/i)).toBeInTheDocument();

    const boundaryDiagramGroup = screen.getByRole("group", {
      name: "Oversight diagram detail level",
    });
    fireEvent.click(within(boundaryDiagramGroup).getByRole("button", { name: "Technical View" }));
    expect(screen.getByText(/TB-1 · Dept Emulators/i)).toBeInTheDocument();

    // Footer About & Limits modal opens and contains expandable A02/T14/T15/T17/T18 footnote
    const footer = screen.getByRole("contentinfo");
    fireEvent.click(within(footer).getByRole("button", { name: /About & Limits/i }));
    const dialog = screen.getByRole("dialog", { name: /About & Honest Limits/i });
    fireEvent.click(within(dialog).getByRole("button", { name: /Reference Footnote/i }));
    for (const code of ["A02", "T14", "T15", "T17", "T18"]) {
      expect(within(dialog).getAllByText(new RegExp(code)).length).toBeGreaterThan(0);
    }
  });

  it("freezes HeroWalkthrough autoplay under prefers-reduced-motion: reduce", () => {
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
      render(<VerifierView isOnline={false} />);
      expect(screen.getByText("1. Department issues & seals")).toBeInTheDocument();
      const nextBtn = screen.getByRole("button", { name: /Show next walkthrough step/i });
      expect(nextBtn).toHaveTextContent("Next Step");
      fireEvent.click(nextBtn);
      expect(screen.getByText("2. Logged & witnessed publicly")).toBeInTheDocument();
    } finally {
      window.matchMedia = originalMatchMedia;
    }
  });

  it("switches live between EN, Hindi, and Marathi in simple citizen-friendly language", () => {
    render(
      <I18nProvider>
        <App />
      </I18nProvider>
    );

    const langSelect = screen.getByLabelText("Language") as HTMLSelectElement;
    expect(langSelect.value).toBe("en");
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Verify a Government Record");

    // Switch to Hindi
    fireEvent.change(langSelect, { target: { value: "hi" } });
    expect(document.documentElement.lang).toBe("hi");
    expect(window.localStorage.getItem("btl_lang")).toBe("hi");
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("सरकारी रिकॉर्ड की जाँच करें");
    const nav = screen.getByRole("navigation", { name: "Primary" });
    expect(within(nav).getByRole("button", { name: "जारी करें व प्रबंधन" })).toBeInTheDocument();
    expect(within(nav).getByRole("button", { name: "निगरानी" })).toBeInTheDocument();

    // Switch to Marathi
    fireEvent.change(langSelect, { target: { value: "mr" } });
    expect(document.documentElement.lang).toBe("mr");
    expect(window.localStorage.getItem("btl_lang")).toBe("mr");
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("सरकारी दाखला किंवा नोंद तपासा");
    expect(within(nav).getByRole("button", { name: "दाखले व व्यवस्थापन" })).toBeInTheDocument();
    expect(within(nav).getByRole("button", { name: "तपासणी व सूचना" })).toBeInTheDocument();
    expect(screen.getByText(/योग्य प्रमाणपत्र/)).toBeInTheDocument();

    // Reset back to English
    fireEvent.change(langSelect, { target: { value: "en" } });
    expect(document.documentElement.lang).toBe("en");
  });
});

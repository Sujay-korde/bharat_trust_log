import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MonitorsView } from "../components/MonitorsView";
import { I18nProvider } from "../i18n/I18nContext";

function mockJson(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function encodeEnvelope(obj: Record<string, unknown>): string {
  return btoa(JSON.stringify(obj));
}

describe("Audit Ledger — Public Table, 3-Witness Strip & Side-by-Side Inspector", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders summary strip, 3 witnesses, clean 6-column table, and opens side-by-side sandbox inspector", async () => {
    const revEnvelope = {
      specversion: "1.0",
      id: "evt-rev-01",
      source: "urn:btl:dept:mh-revenue-demo",
      type: "gov.record.issued",
      subject: "urn:btl:seed:rev-01",
      time: "2026-12-30T10:00:00Z",
      data: {
        record_type: "income_certificate",
        record_commitment: "sha256:" + "ab".repeat(32),
        decision_time: "2026-12-30T09:59:00Z",
        submission_class: "NORMAL",
      },
      signatures: [{ role: "preparer" }, { role: "approver" }],
    };
    const rtiEnvelope = {
      specversion: "1.0",
      id: "evt-rti-03",
      source: "urn:btl:dept:mh-rti-demo",
      type: "gov.rti.application.received",
      subject: "urn:btl:seed:rti-03",
      time: "2026-12-30T10:00:00Z",
      data: {
        record_type: "rti_application",
        case_commitment: "sha256:" + "cd".repeat(32),
        decision_time: "2026-11-15T10:00:00Z",
        submission_class: "BACKFILL",
      },
      signatures: [{ role: "preparer" }],
    };

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.includes("/api/rm/monitor/v1/status")) {
        return mockJson({ status: "ALERTS", alert_count: 1 });
      }
      if (url.includes("/api/rm/monitor/v1/alerts")) {
        return mockJson({
          count: 1,
          alerts: [
            {
              alert_id: "a1",
              alert_code: "RTI_overdue_30d",
              severity: "MEDIUM",
              record_ref: "urn:btl:seed:rti-03",
              event_id: "evt-rti-03",
              mismatch_summary: "RTI reply overdue after 45 days.",
              evidence: { elapsed_days: 45 },
              created_at_utc: "2026-12-30T10:05:00Z",
            },
          ],
        });
      }
      if (url.includes("/api/lm/monitor/v1/status")) {
        return mockJson({ status: "OK", last_seen_tree_size: 2, alert_count: 0 });
      }
      if (url.includes("/api/lm/monitor/v1/alerts")) {
        return mockJson({ count: 0, alerts: [] });
      }
      if (url.includes("/api/btl/v1/checkpoints/latest")) {
        return mockJson({
          tree_size: 2,
          root_hash_b64: "abc",
          timestamp_unix: 1798624800,
          cosignatures: ["— w1 sig", "— w2 sig", "— w3 sig"],
          is_witnessed: true,
        });
      }
      if (url.includes("/api/btl/v1/entries")) {
        expect(url).toContain("start=0&end=1");
        return mockJson({
          start: 0,
          end: 1,
          count: 2,
          entries: [
            {
              leaf_index: 0,
              event_id: "evt-rev-01",
              source: "urn:btl:dept:mh-revenue-demo",
              event_type: "gov.record.issued",
              canonical_hash: "sha256:" + "11".repeat(32),
              envelope_bytes_b64: encodeEnvelope(revEnvelope),
              submission_class: "NORMAL",
              accepted_at: "2026-12-30T10:00:00Z",
            },
            {
              leaf_index: 1,
              event_id: "evt-rti-03",
              source: "urn:btl:dept:mh-rti-demo",
              event_type: "gov.rti.application.received",
              canonical_hash: "sha256:" + "22".repeat(32),
              envelope_bytes_b64: encodeEnvelope(rtiEnvelope),
              submission_class: "BACKFILL",
              accepted_at: "2026-12-30T10:00:00Z",
            },
          ],
        });
      }
      if (url.includes("/dept/demo-session")) {
        return mockJson({ token: "demo-tok-123", role: "auditor", expires_in_sec: 900 });
      }
      if (url.includes("/dept/audit-sandbox/compare")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as { action?: string; edited_value?: string };
        if (body.action === "edit") {
          return mockJson({
            verdict: "TAMPERED",
            plain_title: "Mismatch — record was changed after logging",
            plain_summary: "The live department value no longer matches the locked public log seal.",
            plain_why: "Even a single changed character produces a completely different digital seal.",
            department_db: {
              present: true,
              fields: [
                { key: "band", label: "Value / Band", value: body.edited_value ?? "SYNTH_BAND_Z", original_value: "SYNTH_BAND_A", changed: true },
              ],
            },
            public_log: {
              sealed_date: "2026-12-30",
              signed_by: "2 authorized officers",
              witnesses_agreed: 3,
              commitment_short: "sha256:abcd…1234",
              leaf_index: 0,
              event_id: "evt-sandbox-1",
              expected_note: "Locked seal expects original value (SYNTH_BAND_A).",
            },
            monitor_alert: {
              alert_code: "tampered",
              severity: "CRITICAL",
              mismatch_summary: "Commitment mismatch detected by Record Monitor.",
            },
            timeline: [],
          });
        }
        return mockJson({
          verdict: "MATCH",
          plain_title: "Matches Public Log",
          plain_summary: "Department database matches the locked public log entry.",
          plain_why: "Recomputed fingerprint matches the sealed copy signed by 2 officers.",
          department_db: {
            present: true,
            fields: [
              { key: "band", label: "Value / Band", value: "SYNTH_BAND_A", original_value: "SYNTH_BAND_A", changed: false },
            ],
          },
          public_log: {
            sealed_date: "2026-12-30",
            signed_by: "2 authorized officers",
            witnesses_agreed: 3,
            commitment_short: "sha256:abcd…1234",
            leaf_index: 0,
            event_id: "evt-sandbox-1",
            expected_note: "Locked seal matches SYNTH_BAND_A.",
          },
          monitor_alert: null,
          timeline: [],
        });
      }
      if (url.includes("/dept/attack-lab/status")) {
        return mockJson({ enabled: true, drills: [] });
      }
      return mockJson({ status: "OK" });
    });

    render(
      <I18nProvider>
        <MonitorsView />
      </I18nProvider>
    );

    // Band 1: Plain-English summary strip
    await waitFor(() => {
      expect(screen.getByTestId("ledger-summary-strip")).toBeInTheDocument();
    });
    expect(screen.getByText(/2 records checked/i)).toBeInTheDocument();
    expect(screen.getByText(/1 needs attention/i)).toBeInTheDocument();
    expect(screen.getByText(/3 of 3 witnesses agree/i)).toBeInTheDocument();

    // Band 2: 3-Witness visual strip
    expect(screen.getByTestId("witness-agreement-strip")).toBeInTheDocument();
    expect(screen.getByText("Witness 1")).toBeInTheDocument();
    expect(screen.getByText("Witness 2")).toBeInTheDocument();
    expect(screen.getByText("Witness 3")).toBeInTheDocument();

    // Band 4: Clean Public Ledger table with both records (desktop table + mobile cards)
    expect(screen.getAllByText(/urn:btl:seed:rev-01/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/urn:btl:seed:rti-03/).length).toBeGreaterThan(0);

    // Advanced Security Checks drawer starts collapsed (no drill button wall on screen!)
    expect(screen.getByRole("button", { name: /advanced security checks/i })).toHaveAttribute(
      "aria-expanded",
      "false"
    );

    // Filter to Needs Attention -> shows rti-03 only
    fireEvent.click(screen.getByRole("button", { name: /needs attention/i }));
    expect(screen.queryByText(/urn:btl:seed:rev-01/)).not.toBeInTheDocument();
    expect(screen.getAllByText(/urn:btl:seed:rti-03/).length).toBeGreaterThan(0);

    // Back to All -> click Inspect specifically on rev-01 -> opens Side-by-Side Inspector
    fireEvent.click(screen.getByRole("button", { name: /^all/i }));
    const revRow = screen.getByText("urn:btl:seed:rev-01", { selector: "td div" }).closest("tr")!;
    fireEvent.click(revRow.querySelector("button")!);

    await waitFor(() => {
      expect(screen.getByTestId("record-inspector-drawer")).toBeInTheDocument();
    });
    expect(screen.getByText(/department database \(live\)/i)).toBeInTheDocument();
    expect(screen.getByText(/public log \(locked copy\)/i)).toBeInTheDocument();

    // Trigger real sandbox Edit Value in DB -> flips to crimson mismatch!
    fireEvent.click(screen.getByRole("button", { name: /edit value in db/i }));
    await waitFor(() => {
      expect(screen.getByText(/mismatch — record was changed after logging/i)).toBeInTheDocument();
    });
    expect(screen.getByText(/SYNTH_BAND_Z/)).toBeInTheDocument();
  });
});

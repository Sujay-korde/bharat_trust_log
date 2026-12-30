import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { I18nProvider } from "../i18n/I18nContext";

function mockJson(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Phase 3: Role Lens, Storytelling, Hash Routing, A11y & I18n", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.location.hash = "";
    window.localStorage.clear();
  });

  it("renders single skip link, role lens switcher, and Without-vs-With BTL comparison", () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJson({ status: "ready" }));

    render(
      <I18nProvider>
        <App />
      </I18nProvider>
    );

    // Exactly 1 skip link (duplicate desktop link removed)
    const skipLinks = screen.getAllByRole("link", { name: /skip to main content/i });
    expect(skipLinks).toHaveLength(1);

    // Role lens switcher has 3 roles
    expect(screen.getByRole("button", { name: /citizen verifier/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /department officer/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /independent auditor/i })).toBeInTheDocument();

    // Above-the-fold Without BTL vs With BTL comparison present
    expect(screen.getByTestId("why-btl-comparison")).toBeInTheDocument();
    expect(screen.getAllByText(/without btl/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/with btl/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/digilocker/i).length).toBeGreaterThan(0);
  });

  it("persists hash routes across render and shows honest demo role notice", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.includes("/monitor/v1/status")) {
        return mockJson({ state: "OK", status: "OK" });
      }
      if (url.includes("/monitor/v1/alerts")) {
        return mockJson({ count: 0, alerts: [] });
      }
      if (url.includes("/dept/attack-lab/status")) {
        return mockJson({ enabled: true, drills: [] });
      }
      return mockJson({ status: "ready" });
    });

    window.location.hash = "#/officer/land";
    const { unmount } = render(
      <I18nProvider>
        <App />
      </I18nProvider>
    );

    expect(
      screen.getByText(/demo role session for synthetic walkthrough/i)
    ).toBeInTheDocument();
    expect(screen.getByText(/mahabhumi e-ferfar/i)).toBeInTheDocument();
    unmount();

    window.location.hash = "#/lab";
    render(
      <I18nProvider>
        <App />
      </I18nProvider>
    );
    await waitFor(() => {
      expect(screen.getByTestId("insider-attack-lab")).toBeInTheDocument();
    });
    expect(
      screen.getByText(/demo role session for synthetic walkthrough/i)
    ).toBeInTheDocument();
  });

  it("opens 3-Min Judge Walkthrough and Measured Scale Card with real e5 metrics", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJson({ status: "ready" }));

    render(
      <I18nProvider>
        <App />
      </I18nProvider>
    );

    fireEvent.click(screen.getByRole("button", { name: /3-min(ute)? judge walkthrough/i }));
    expect(screen.getByTestId("judge-walkthrough-drawer")).toBeInTheDocument();
    expect(screen.getByText(/insider attack lab/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /about & limits/i }));
    const scaleCard = screen.getByTestId("measured-scale-card");
    expect(scaleCard).toBeInTheDocument();
    expect(scaleCard.textContent).toContain("100,000");
    expect(scaleCard.textContent).toContain("0.565 ms");
    expect(scaleCard.textContent).toContain("6.787 ms");
    expect(scaleCard.textContent).toContain("13 May 2027");
    expect(scaleCard.textContent?.toLowerCase()).toContain("zero mous signed");
  });

  it("updates document.title dynamically for EN / HI / MR", () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJson({ status: "ready" }));

    render(
      <I18nProvider>
        <App />
      </I18nProvider>
    );

    const select = screen.getByLabelText(/language/i);
    fireEvent.change(select, { target: { value: "hi" } });
    expect(document.title).toContain("भारत ट्रस्ट लॉग");

    fireEvent.change(select, { target: { value: "mr" } });
    expect(document.title).toContain("भारत ट्रस्ट लॉग");
    expect(document.title).toContain("तपासणी");
  });

  it("ensures every form field in Verifier and Officer views has an id, name, and accessible label", () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(mockJson({ status: "ready" }));

    const { container } = render(
      <I18nProvider>
        <App />
      </I18nProvider>
    );

    const checkFields = () => {
      const fields = Array.from(container.querySelectorAll("input, select, textarea"));
      expect(fields.length).toBeGreaterThan(0);
      const missing: string[] = [];
      for (const el of fields) {
        const id = el.getAttribute("id");
        const name = el.getAttribute("name");
        const ariaLabel = el.getAttribute("aria-label");
        const hasLabelEl = id ? Boolean(container.querySelector(`label[for="${id}"]`)) : false;
        const wrappedByLabel = Boolean(el.closest("label"));
        if (!id || !name || (!ariaLabel && !hasLabelEl && !wrappedByLabel)) {
          missing.push(
            `${el.tagName} id=${String(id)} name=${String(name)} aria=${String(ariaLabel)}`
          );
        }
      }
      expect(missing).toEqual([]);
    };

    checkFields();
    // Switch to Officer view to check all Revenue/RTI/Land/Lookup inputs too
    fireEvent.click(screen.getByRole("button", { name: /department officer/i }));
    checkFields();
  });
});

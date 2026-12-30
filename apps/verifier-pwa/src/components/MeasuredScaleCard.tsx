import React from "react";

/**
 * Measured Scale & National Pilot Readiness Card.
 * Every numeric value is taken verbatim from docs/benchmarks/e5_benchmark_report.md
 * (SYNTHETIC DEMO ONLY — single-host SQLite WAL measurements, A02).
 */
export const MeasuredScaleCard: React.FC = () => {
  return (
    <section
      data-testid="measured-scale-card"
      className="rounded-xl border border-[#D6E0EB] bg-[#F7F9FC] p-4 text-xs text-[#334E68]"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#D6E0EB] pb-2.5">
        <h3 className="text-sm font-bold text-[#0F2942]">
          Measured Scale &amp; National Pilot Readiness
        </h3>
        <span className="rounded-full bg-[#E6F4F0] px-2.5 py-0.5 text-[11px] font-semibold text-[#0B5D48]">
          Verified e5 Benchmarks (No Estimates)
        </span>
      </div>

      {/* Exact verified metrics from docs/benchmarks/e5_benchmark_report.md */}
      <div className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <div className="rounded-lg border border-[#D6E0EB] bg-white p-2.5">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-[#4A6178]">
            Merkle Tree Tested
          </div>
          <div className="mt-1 text-base font-bold text-[#0F2942] tabular-nums">100,000 leaves</div>
          <div className="text-[10px] text-[#4A6178]">27.0 s full WAL build</div>
        </div>

        <div className="rounded-lg border border-[#D6E0EB] bg-white p-2.5">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-[#4A6178]">
            Inclusion Proof Size
          </div>
          <div className="mt-1 text-base font-bold text-[#0F2942] tabular-nums">17 hashes</div>
          <div className="text-[10px] text-[#4A6178]">544 B raw (log₂ growth)</div>
        </div>

        <div className="rounded-lg border border-[#D6E0EB] bg-white p-2.5">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-[#4A6178]">
            Verify p50 (Python)
          </div>
          <div className="mt-1 text-base font-bold text-[#0B5D48] tabular-nums">0.565 ms</div>
          <div className="text-[10px] text-[#4A6178]">warm · p95 0.946 ms</div>
        </div>

        <div className="rounded-lg border border-[#D6E0EB] bg-white p-2.5">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-[#4A6178]">
            Verify p50 (Node JS)
          </div>
          <div className="mt-1 text-base font-bold text-[#0B5D48] tabular-nums">6.787 ms</div>
          <div className="text-[10px] text-[#4A6178]">&gt;200× under 2,000 ms goal</div>
        </div>
      </div>

      <div className="mt-3 space-y-2 leading-relaxed">
        <p>
          <strong className="text-[#0F2942]">Honest SQLite WAL Write Caveat (BM-04):</strong>{" "}
          Single-writer demo ingestion measured{" "}
          <span className="font-mono font-semibold text-[#0F2942]">p95 = 302 ms</span> at 1 worker
          and <span className="font-mono font-semibold text-[#0F2942]">p95 = 1,425 ms</span> at 20
          workers. Production swaps SQLite WAL for PostgreSQL HA + Go Tessera behind the unchanged{" "}
          <code className="font-mono">/v1</code> OpenAPI 3.1 contract.
        </p>

        <p>
          <strong className="text-[#0F2942]">Printed QR Byte-Size Truth (BM-07):</strong> Raw 100k
          JSON proof bundles (<span className="font-mono">3,241–3,648 B</span>) exceed QR v40 binary
          max (<span className="font-mono">2,953 B</span> at ECC L).{" "}
          <code className="font-mono">zlib-9</code> compressed JSON (
          <span className="font-mono">1,970–2,074 B</span>) fits ECC L, though high-reliability
          printed scanning still favors compact CBOR/base45 or fallback URL.
        </p>

        <p>
          <strong className="text-[#0F2942]">DPDP Rules 2025 &amp; Open Legal Review:</strong> Full
          enforcement timeline tracks <strong className="text-[#0F2942]">13 May 2027</strong>. Open
          legal/policy review items remain tracked honestly (<code className="font-mono">G02</code>{" "}
          erasure vs. append-only commitments, <code className="font-mono">G07</code> statutory
          retention alignment).
        </p>

        <p>
          <strong className="text-[#0F2942]">Multi-Institution Witness Model:</strong>{" "}
          <em>Proposed, zero MOUs signed</em> — production splits witness roles across independent
          institutions (e.g., NIC/state audit body, academic security lab, civic oversight group)
          rather than single-host processes (<code className="font-mono">A02</code>).
        </p>
      </div>
    </section>
  );
};

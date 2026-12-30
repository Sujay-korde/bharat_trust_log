import React, { useEffect, useState } from "react";
import { useI18n } from "../i18n/I18nContext";

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export const HeroWalkthrough: React.FC = () => {
  const { t } = useI18n();
  const [reducedMotion, setReducedMotion] = useState<boolean>(prefersReducedMotion);
  const [activeBeat, setActiveBeat] = useState<number>(0);
  const [playing, setPlaying] = useState<boolean>(() => !prefersReducedMotion());

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const handleChange = (e: MediaQueryListEvent) => {
      setReducedMotion(e.matches);
      if (e.matches) {
        setPlaying(false);
        setActiveBeat(0);
      }
    };
    mq.addEventListener("change", handleChange);
    return () => mq.removeEventListener("change", handleChange);
  }, []);

  useEffect(() => {
    if (!playing || reducedMotion) return;
    const id = window.setInterval(() => {
      setActiveBeat((prev) => (prev + 1) % t.walkthroughBeats.length);
    }, 1250);
    return () => window.clearInterval(id);
  }, [playing, reducedMotion, t.walkthroughBeats.length]);

  const beat = t.walkthroughBeats[activeBeat] ?? t.walkthroughBeats[0]!;

  return (
    <div
      className="btl-card-raised overflow-hidden"
      aria-label={t.walkthroughTitle}
    >
      {/* Top chrome bar */}
      <div className="flex items-center justify-between border-b border-[#E2E8F0] bg-white px-4 py-2.5">
        <span className="text-[12px] font-semibold text-[#0F2942]">
          {t.walkthroughTitle}
        </span>
        <button
          type="button"
          onClick={() => {
            if (reducedMotion) {
              setActiveBeat((prev) => (prev + 1) % t.walkthroughBeats.length);
              return;
            }
            setPlaying((p) => !p);
          }}
          aria-label={
            reducedMotion
              ? "Show next walkthrough step"
              : playing
                ? "Pause walkthrough animation"
                : "Play walkthrough animation"
          }
          className="focus-ring inline-flex items-center gap-1.5 rounded-full border border-[#CBD5E1] bg-white px-2.5 py-0.5 text-[11px] font-medium text-[#334E68] transition-colors hover:border-[#0F2942] hover:text-[#0F2942]"
        >
          {reducedMotion ? (
            t.walkthroughNext
          ) : playing ? (
            <>
              <svg aria-hidden="true" className="h-2.5 w-2.5" viewBox="0 0 12 12" fill="currentColor">
                <rect x="2" y="2" width="3" height="8" rx="0.5" />
                <rect x="7" y="2" width="3" height="8" rx="0.5" />
              </svg>
              {t.walkthroughPause}
            </>
          ) : (
            <>
              <svg aria-hidden="true" className="h-2.5 w-2.5" viewBox="0 0 12 12" fill="currentColor">
                <path d="M3 2l7 4-7 4V2z" />
              </svg>
              {t.walkthroughPlay}
            </>
          )}
        </button>
      </div>

      {/* Dot-grid Eraser-style animation stage */}
      <div className="diagram-stage px-4 py-6">
        <svg
          viewBox="0 0 380 210"
          className="mx-auto block h-auto w-full max-w-[380px]"
          fill="none"
          role="img"
          aria-label={beat.title}
        >
          {/* Beat 1: Department issues & seals */}
          <g
            style={{
              opacity: activeBeat === 0 ? 1 : 0,
              transition: "opacity 0.28s cubic-bezier(0.4, 0, 0.2, 1)",
              pointerEvents: activeBeat === 0 ? "auto" : "none",
            }}
          >
            <rect x="34" y="34" width="176" height="142" rx="12" fill="#FFFFFF" stroke="#0F2942" strokeWidth="1.8" />
            <rect x="34" y="34" width="176" height="26" rx="12" fill="#0F2942" />
            <rect x="34" y="48" width="176" height="12" fill="#0F2942" />
            <rect x="48" y="44" width="66" height="5" rx="2.5" fill="#F7F9FC" fillOpacity="0.88" />
            <rect x="48" y="76" width="104" height="7" rx="3.5" fill="#0F2942" fillOpacity="0.85" />
            <rect x="48" y="94" width="142" height="5" rx="2.5" fill="#334E68" fillOpacity="0.32" />
            <rect x="48" y="108" width="118" height="5" rx="2.5" fill="#334E68" fillOpacity="0.25" />
            <rect x="48" y="132" width="76" height="24" rx="6" fill="#E6F4F0" stroke="#0E7A5F" strokeWidth="1.2" />
            <text x="86" y="148" textAnchor="middle" fontFamily="system-ui, sans-serif" fontSize="10" fontWeight="600" fill="#0B5D48">2 Keys</text>

            <path d="M214 105H250" stroke="#0F2942" strokeWidth="1.8" strokeLinecap="round" />
            <path d="M244 99L252 105L244 111" stroke="#0F2942" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />

            <rect x="256" y="60" width="90" height="90" rx="14" fill="#FFFFFF" stroke="#0E7A5F" strokeWidth="1.8" />
            <rect x="281" y="96" width="40" height="32" rx="7" fill="#E6F4F0" stroke="#0E7A5F" strokeWidth="1.8" />
            <path d="M291 96V88C291 82.477 295.477 78 301 78C306.523 78 311 82.477 311 88V96" stroke="#0E7A5F" strokeWidth="1.8" />
            <circle cx="301" cy="112" r="3.5" fill="#0E7A5F" />
            <text x="301" y="142" textAnchor="middle" fontFamily="system-ui, sans-serif" fontSize="9.5" fontWeight="600" fill="#0B5D48">SHA-256</text>
          </g>

          {/* Beat 2: Logged & witnessed publicly */}
          <g
            style={{
              opacity: activeBeat === 1 ? 1 : 0,
              transition: "opacity 0.28s cubic-bezier(0.4, 0, 0.2, 1)",
              pointerEvents: activeBeat === 1 ? "auto" : "none",
            }}
          >
            <rect x="24" y="34" width="332" height="58" rx="12" fill="#FFFFFF" stroke="#0F2942" strokeWidth="1.6" />
            <text x="42" y="54" fontFamily="system-ui, sans-serif" fontSize="10" fontWeight="600" fill="#4A6178">APPEND-ONLY LOG</text>
            <rect x="42" y="63" width="52" height="18" rx="5" fill="#F1F5F9" stroke="#CBD5E1" />
            <text x="68" y="75" textAnchor="middle" fontFamily="ui-monospace, monospace" fontSize="9.5" fill="#334E68">#101</text>
            <rect x="104" y="63" width="52" height="18" rx="5" fill="#F1F5F9" stroke="#CBD5E1" />
            <text x="130" y="75" textAnchor="middle" fontFamily="ui-monospace, monospace" fontSize="9.5" fill="#334E68">#102</text>
            <rect x="166" y="63" width="52" height="18" rx="5" fill="#F1F5F9" stroke="#CBD5E1" />
            <text x="192" y="75" textAnchor="middle" fontFamily="ui-monospace, monospace" fontSize="9.5" fill="#334E68">#103</text>
            <rect x="228" y="63" width="110" height="18" rx="5" fill="#E6F4F0" stroke="#0E7A5F" strokeWidth="1.4" />
            <text x="283" y="75" textAnchor="middle" fontFamily="ui-monospace, monospace" fontSize="9.5" fontWeight="700" fill="#0B5D48">+ #104</text>

            <path d="M190 92V114" stroke="#0F2942" strokeWidth="1.5" />
            <path d="M84 114H296" stroke="#0F2942" strokeWidth="1.5" />
            <path d="M84 114V128" stroke="#0E7A5F" strokeWidth="1.5" />
            <path d="M190 114V128" stroke="#0E7A5F" strokeWidth="1.5" />
            <path d="M296 114V128" stroke="#0E7A5F" strokeWidth="1.5" />

            {[36, 142, 248].map((x, idx) => (
              <g key={x}>
                <rect x={x} y="128" width="96" height="54" rx="10" fill="#FFFFFF" stroke="#0E7A5F" strokeWidth="1.5" />
                <circle cx={x + 22} cy="155" r="10" fill="#E6F4F0" />
                <path
                  d={`M${x + 17.5} 155.5L${x + 20.5} 158.5L${x + 26.5} 152`}
                  stroke="#0E7A5F"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
                <text x={x + 39} y="152" fontFamily="system-ui, sans-serif" fontSize="10" fontWeight="600" fill="#0F2942">
                  W{idx + 1}
                </text>
                <text x={x + 39} y="165" fontFamily="system-ui, sans-serif" fontSize="9" fill="#0B5D48">
                  ✓
                </text>
              </g>
            ))}
          </g>

          {/* Beat 3: Verify anywhere, even offline */}
          <g
            style={{
              opacity: activeBeat === 2 ? 1 : 0,
              transition: "opacity 0.28s cubic-bezier(0.4, 0, 0.2, 1)",
              pointerEvents: activeBeat === 2 ? "auto" : "none",
            }}
          >
            <rect x="34" y="66" width="96" height="84" rx="10" fill="#FFFFFF" stroke="#0F2942" strokeWidth="1.6" />
            <rect x="48" y="84" width="44" height="6" rx="3" fill="#0F2942" />
            <rect x="48" y="98" width="66" height="4" rx="2" fill="#334E68" fillOpacity="0.35" />
            <rect x="48" y="109" width="54" height="4" rx="2" fill="#334E68" fillOpacity="0.28" />
            <rect x="48" y="124" width="48" height="14" rx="4" fill="#F1F5F9" />
            <text x="72" y="134" textAnchor="middle" fontFamily="ui-monospace, monospace" fontSize="8.5" fontWeight="600" fill="#334E68">.json</text>

            <path d="M136 108H176" stroke="#0F2942" strokeWidth="1.8" strokeDasharray="4 3" strokeLinecap="round" />
            <path d="M170 102L178 108L170 114" stroke="#0F2942" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />

            <rect x="186" y="42" width="160" height="130" rx="14" fill="#FFFFFF" stroke="#0F2942" strokeWidth="1.6" strokeDasharray="6 4" />
            <rect x="208" y="56" width="116" height="22" rx="11" fill="#FEF3C7" stroke="#B45309" strokeOpacity="0.4" />
            <circle cx="222" cy="67" r="3.5" fill="#B45309" />
            <text x="272" y="71" textAnchor="middle" fontFamily="system-ui, sans-serif" fontSize="9.5" fontWeight="600" fill="#92400E">OFFLINE OK</text>
            <circle cx="266" cy="112" r="20" fill="#E6F4F0" stroke="#0E7A5F" strokeWidth="1.6" />
            <path d="M258 112.5L263.5 118L274 106.5" stroke="#0E7A5F" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
            <text x="266" y="152" textAnchor="middle" fontFamily="system-ui, sans-serif" fontSize="10.5" fontWeight="600" fill="#0F2942">Local Check</text>
          </g>

          {/* Beat 4: Alterations fail instantly */}
          <g
            style={{
              opacity: activeBeat === 3 ? 1 : 0,
              transition: "opacity 0.28s cubic-bezier(0.4, 0, 0.2, 1)",
              pointerEvents: activeBeat === 3 ? "auto" : "none",
            }}
          >
            <rect x="22" y="42" width="156" height="128" rx="12" fill="#FFFFFF" stroke="#0E7A5F" strokeWidth="1.8" />
            <rect x="22" y="42" width="156" height="32" rx="12" fill="#E6F4F0" />
            <rect x="22" y="62" width="156" height="12" fill="#E6F4F0" />
            <circle cx="42" cy="58" r="8" fill="#0E7A5F" />
            <path d="M38.5 58.2L41 60.7L45.8 55.5" stroke="#FFFFFF" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
            <text x="58" y="62" fontFamily="system-ui, sans-serif" fontSize="11" fontWeight="700" fill="#0B5D48">MATCH ✓</text>
            <rect x="38" y="92" width="118" height="6" rx="3" fill="#0F2942" fillOpacity="0.2" />
            <rect x="38" y="108" width="96" height="6" rx="3" fill="#0F2942" fillOpacity="0.16" />
            <rect x="38" y="130" width="124" height="22" rx="6" fill="#E6F4F0" />
            <text x="100" y="145" textAnchor="middle" fontFamily="ui-monospace, monospace" fontSize="9.5" fontWeight="600" fill="#0B5D48">OK</text>

            <rect x="202" y="42" width="156" height="128" rx="12" fill="#FFFFFF" stroke="#B91C1C" strokeWidth="1.8" strokeDasharray="5 3" />
            <rect x="202" y="42" width="156" height="32" rx="12" fill="#FEE2E2" />
            <rect x="202" y="62" width="156" height="12" fill="#FEE2E2" />
            <circle cx="222" cy="58" r="8" fill="#B91C1C" />
            <path d="M219 55L225 61M225 55L219 61" stroke="#FFFFFF" strokeWidth="1.8" strokeLinecap="round" />
            <text x="238" y="62" fontFamily="system-ui, sans-serif" fontSize="11" fontWeight="700" fill="#991B1B">FAIL ✕</text>
            <rect x="218" y="92" width="118" height="6" rx="3" fill="#B91C1C" fillOpacity="0.25" />
            <rect x="218" y="108" width="96" height="6" rx="3" fill="#B91C1C" fillOpacity="0.2" />
            <rect x="218" y="130" width="124" height="22" rx="6" fill="#FEE2E2" />
            <text x="280" y="145" textAnchor="middle" fontFamily="ui-monospace, monospace" fontSize="9.5" fontWeight="600" fill="#991B1B">1 byte ≠</text>
          </g>
        </svg>
      </div>

      {/* Caption & 4 clickable step dots */}
      <div className="border-t border-[#E2E8F0] bg-white px-4 py-3.5">
        <div className="flex items-start justify-between gap-3">
          <div>
            <p className="text-sm font-semibold text-[#0F2942]">{beat.title}</p>
            <p className="mt-0.5 text-xs text-[#4A6178]">{beat.caption}</p>
          </div>
          <div className="flex shrink-0 items-center gap-1.5 pt-1" role="tablist" aria-label="Walkthrough steps">
            {t.walkthroughBeats.map((b, idx) => {
              const active = idx === activeBeat;
              return (
                <button
                  key={b.title}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  aria-label={`Show step ${idx + 1}: ${b.title}`}
                  onClick={() => {
                    setActiveBeat(idx);
                    setPlaying(false);
                  }}
                  className={`focus-ring h-2 rounded-full transition-all ${
                    active ? "w-5 bg-[#0F2942]" : "w-2 bg-[#CBD5E1] hover:bg-[#4A6178]"
                  }`}
                />
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};

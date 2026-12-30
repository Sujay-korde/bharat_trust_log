import React from "react";

interface LimitsBannerProps {
  onOpenModal?: () => void;
}

/**
 * Compact plain-language honesty pointer retained for modular reuse.
 * Detailed limits & threat footnotes live in AboutLimitsModal.
 */
export const LimitsBanner: React.FC<LimitsBannerProps> = ({ onOpenModal }) => {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#E2E8F0] pt-4 text-xs text-[#4A6178]">
      <p>
        Synthetic prototype — checks cryptographic inclusion as of a saved snapshot, not real-world
        facts or legal status.
      </p>
      {onOpenModal && (
        <button
          type="button"
          onClick={onOpenModal}
          className="focus-ring font-medium text-[#0F2942] underline underline-offset-2 hover:text-[#163656]"
        >
          About &amp; Limits
        </button>
      )}
    </div>
  );
};

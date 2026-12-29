import React from "react";

export type SealVariant = "intact" | "verified" | "broken" | "practice";

interface SealMarkProps {
  variant?: SealVariant;
  size?: number;
  stamp?: boolean;
  className?: string;
  label?: string;
}

/**
 * Mandate Seal Mark — the signature emblem of Mandate Protocol.
 * A 12-notched wax/ink seal representing signed human authority:
 * - intact: solid notched seal with monogram M (active pass)
 * - verified: solid notched seal with crisp checkmark (verified receipt)
 * - broken: cracked seal with diagonal fissure (stopped or revoked pass)
 * - practice: dashed outline seal (practice / not real)
 */
export const SealMark: React.FC<SealMarkProps> = ({
  variant = "intact",
  size = 24,
  stamp = false,
  className = "",
  label,
}) => {
  // 12-lobe scalloped/notched seal path on a 32x32 viewBox
  const sealPath =
    "M16 1.8 L18.5 3.6 L21.6 3.1 L22.9 5.9 L25.9 6.7 L26.0 9.8 L28.4 11.7 L27.3 14.6 L28.8 17.3 L26.7 19.6 L27.0 22.7 L24.1 24.0 L23.2 27.0 L20.1 27.0 L18.1 29.3 L15.2 28.2 L12.5 29.6 L10.3 27.4 L7.2 27.6 L5.9 24.8 L3.0 23.9 L3.0 20.8 L0.8 18.8 L1.9 15.9 L0.5 13.2 L2.7 11.0 L2.5 7.9 L5.4 6.6 L6.3 3.7 L9.4 3.7 L11.4 1.5 L14.3 2.6 Z";

  const cls = [
    "mandate-seal",
    `mandate-seal--${variant}`,
    stamp ? "mandate-seal--stamp" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 30 31"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={cls}
      role={label ? "img" : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    >
      {variant === "practice" ? (
        <>
          <circle
            cx="15"
            cy="15.5"
            r="12.5"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeDasharray="3.2 2.6"
          />
          <circle
            cx="15"
            cy="15.5"
            r="8.8"
            stroke="currentColor"
            strokeWidth="1"
            strokeDasharray="2 2"
            opacity="0.7"
          />
          <path
            d="M10.8 19.6V11.6L15 16.2L19.2 11.6V19.6"
            stroke="currentColor"
            strokeWidth="1.7"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </>
      ) : variant === "broken" ? (
        <>
          <path d={sealPath} fill="currentColor" opacity="0.16" />
          <path
            d={sealPath}
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinejoin="round"
          />
          <path
            d="M19.8 5.2L16.2 11.8L18.4 15.1L13.6 20.6L11.2 26.2"
            stroke="currentColor"
            strokeWidth="1.9"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          <path
            d="M9.8 12.6L12.6 15.4M17.4 16.2L20.4 19.0"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
            opacity="0.7"
          />
        </>
      ) : variant === "verified" ? (
        <>
          <path d={sealPath} fill="currentColor" />
          <circle
            cx="15"
            cy="15.5"
            r="9.4"
            stroke="var(--seal-inner, #F8F5F0)"
            strokeWidth="1.1"
            opacity="0.45"
          />
          <path
            d="M10.8 15.8L13.7 18.7L19.6 12.4"
            stroke="var(--seal-inner, #F8F5F0)"
            strokeWidth="2.1"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </>
      ) : (
        <>
          <path d={sealPath} fill="currentColor" />
          <circle
            cx="15"
            cy="15.5"
            r="9.4"
            stroke="var(--seal-inner, #F8F5F0)"
            strokeWidth="1.1"
            opacity="0.45"
          />
          <path
            d="M10.8 19.6V11.6L15 16.1L19.2 11.6V19.6"
            stroke="var(--seal-inner, #F8F5F0)"
            strokeWidth="1.9"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </>
      )}
    </svg>
  );
};

/**
 * Editorial empty-state illustration (>64px so it is an illustration, not a small icon).
 * Shows a blank printed permission ticket awaiting its first signed seal.
 */
export const SealTicketIllustration: React.FC<{ variant?: "empty" | "practice" }> = ({
  variant = "empty",
}) => (
  <svg
    width="88"
    height="68"
    viewBox="0 0 88 68"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className="seal-illustration"
    aria-hidden="true"
  >
    <rect
      x="6"
      y="10"
      width="76"
      height="48"
      rx="8"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeDasharray={variant === "practice" ? "4 3" : undefined}
      opacity="0.35"
    />
    <line
      x1="54"
      y1="12"
      x2="54"
      y2="56"
      stroke="currentColor"
      strokeWidth="1.2"
      strokeDasharray="3 3"
      opacity="0.3"
    />
    <line x1="16" y1="24" x2="42" y2="24" stroke="currentColor" strokeWidth="2" strokeLinecap="round" opacity="0.35" />
    <line x1="16" y1="33" x2="36" y2="33" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" opacity="0.22" />
    <line x1="16" y1="42" x2="28" y2="42" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" opacity="0.22" />
    <circle
      cx="68"
      cy="34"
      r="9"
      stroke="var(--accent)"
      strokeWidth="1.5"
      strokeDasharray={variant === "practice" ? "3 2.5" : undefined}
    />
    <path
      d="M64.8 37V31.2L68 34.6L71.2 31.2V37"
      stroke="var(--accent)"
      strokeWidth="1.4"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
  </svg>
);

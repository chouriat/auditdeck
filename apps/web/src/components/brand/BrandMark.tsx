export interface BrandMarkProps {
  readonly className?: string;
}

/**
 * AuditDeck mark: a highlighter-yellow tile carrying a stack of checklist rules,
 * the top one ticked off. Decorative; always paired with the visible app name.
 */
export function BrandMark({ className = 'h-8 w-8' }: BrandMarkProps) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" focusable="false" className={className}>
      <rect width="32" height="32" rx="8" fill="#ffc83d" />
      <path
        d="M7.5 10.5l2.4 2.4 4.6-5"
        fill="none"
        stroke="#14213b"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <rect x="17" y="9" width="8" height="2.6" rx="1.3" fill="#14213b" />
      <rect x="7.5" y="16" width="17.5" height="2.6" rx="1.3" fill="#14213b" opacity="0.55" />
      <rect x="7.5" y="22" width="12" height="2.6" rx="1.3" fill="#14213b" opacity="0.55" />
    </svg>
  );
}

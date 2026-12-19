export interface BrandMarkProps {
  readonly className?: string;
  /** `onDark` uses the blue tile for navy surfaces; `onLight` the navy tile for white ones. */
  readonly tone?: 'onDark' | 'onLight';
}

/**
 * AuditDeck mark: an "A" whose crossbar is a check mark, the audit signed off.
 * Decorative; always paired with the visible app name.
 */
export function BrandMark({ className = 'h-8 w-8', tone = 'onLight' }: BrandMarkProps) {
  const tile = tone === 'onDark' ? '#2251d1' : '#0a2240';
  const check = tone === 'onDark' ? '#bcd0ff' : '#6f9bff';
  return (
    <svg viewBox="0 0 48 48" aria-hidden="true" focusable="false" className={className}>
      <rect width="48" height="48" rx="11" fill={tile} />
      <path
        d="M12.5 36.5 L24 11.5 L35.5 36.5"
        fill="none"
        stroke="#ffffff"
        strokeWidth="3.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M16.6 27.2 L21.4 31.6 L31.4 21"
        fill="none"
        stroke={check}
        strokeWidth="3.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

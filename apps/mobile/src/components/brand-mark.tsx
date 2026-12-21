import { Image } from 'expo-image';

import markOnDark from '../../assets/mark-on-dark.svg';
import markOnLight from '../../assets/mark-on-light.svg';

const MARKS = { onDark: markOnDark, onLight: markOnLight };

/**
 * The AuditDeck "A" whose crossbar is a check mark. `onDark` uses the blue tile for navy
 * surfaces, `onLight` the navy tile, as on the web (components/brand/BrandMark.tsx).
 */
export function BrandMark({
  size = 40,
  tone = 'onDark',
}: {
  readonly size?: number;
  readonly tone?: 'onDark' | 'onLight';
}) {
  return (
    <Image
      source={MARKS[tone]}
      style={{ width: size, height: size }}
      contentFit="contain"
      accessible={false}
    />
  );
}

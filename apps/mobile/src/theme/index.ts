/**
 * AuditDeck "Consultancy" identity, as on the web (apps/web/src/app/globals.css): navy surfaces,
 * white working areas, one clear blue for actions, Albert Sans throughout and IBM Plex Mono for
 * check IDs.
 */
import type { ItemResult } from '@auditdeck/core';

export const colors = Object.freeze({
  ink: '#0a2240',
  inkDeep: '#061631',
  inkLine: '#1d3a63',
  paper: '#f5f7fb',
  white: '#ffffff',
  mist: '#e8eefb',
  brand: '#2251d1',
  brandPressed: '#1a43b3',
  brandSoft: '#bcd0ff',
  highlight: '#6f9bff',
  slate100: '#eceff5',
  slate200: '#d9e0ec',
  slate300: '#b9c4d8',
  slate400: '#8e9bb3',
  slate500: '#5f6d87',
  slate600: '#4a5873',
  slate700: '#36445f',
  slate800: '#1c2b45',
  danger: '#b42318',
  dangerSoft: '#fdecea',
  warning: '#8a5a00',
  warningSoft: '#fff4db',
  success: '#0b6b4f',
  successSoft: '#e6f5ef',
});

export const fonts = Object.freeze({
  regular: 'AlbertSans_400Regular',
  medium: 'AlbertSans_500Medium',
  semibold: 'AlbertSans_600SemiBold',
  bold: 'AlbertSans_700Bold',
  mono: 'IBMPlexMono_500Medium',
});

export const radius = Object.freeze({ sm: 6, md: 10, lg: 14, pill: 999 });

export const space = Object.freeze({ xs: 4, sm: 8, md: 12, lg: 16, xl: 20, xxl: 28 });

export interface ResultStyle {
  readonly label: string;
  readonly fg: string;
  readonly bg: string;
  readonly border: string;
  /** Solid colour of the small marker dot next to the label. */
  readonly dot: string;
}

/** Same labels and colour families as the web workspace (workspace-labels.ts). */
export const RESULT_STYLES: Readonly<Record<ItemResult, ResultStyle>> = Object.freeze({
  PASS: { label: 'Pass', fg: '#064e3b', bg: '#ecfdf5', border: '#6ee7b7', dot: '#059669' },
  FAIL: { label: 'Fail', fg: '#881337', bg: '#fff1f2', border: '#fda4af', dot: '#e11d48' },
  PARTIAL: { label: 'Partial', fg: '#78350f', bg: '#fffbeb', border: '#fcd34d', dot: '#d97706' },
  NA: { label: 'N/A', fg: '#1c2b45', bg: '#eceff5', border: '#b9c4d8', dot: '#8e9bb3' },
  NEEDS_REVIEW: {
    label: 'Needs review',
    fg: '#163a9e',
    bg: '#e8eefb',
    border: '#8fb0ff',
    dot: '#2251d1',
  },
  NOT_STARTED: {
    label: 'Not started',
    fg: '#36445f',
    bg: '#ffffff',
    border: '#b9c4d8',
    dot: '#d9e0ec',
  },
});

/** Results an auditor sets by hand, in the order of the web's shortcut buttons. */
export const PICKABLE_RESULTS: readonly ItemResult[] = Object.freeze([
  'PASS',
  'FAIL',
  'PARTIAL',
  'NA',
  'NEEDS_REVIEW',
]);

export const AUDIT_STATUS_LABELS: Readonly<Record<string, string>> = Object.freeze({
  DRAFT: 'Draft',
  IN_PROGRESS: 'In progress',
  IN_REVIEW: 'In review',
  PUBLISHED: 'Published',
  CLOSED: 'Closed',
  ARCHIVED: 'Archived',
});

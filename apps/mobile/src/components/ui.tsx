import {
  ActivityIndicator,
  Pressable,
  StyleSheet,
  Text,
  View,
  type StyleProp,
  type TextProps,
  type TextStyle,
  type ViewStyle,
} from 'react-native';

import { colors, fonts, radius, RESULT_STYLES, space } from '../theme';

import type { ItemResult, SyncIndicatorState } from '@auditdeck/core';
import type { ReactNode } from 'react';

type Variant = 'display' | 'title' | 'heading' | 'body' | 'label' | 'caption' | 'mono';

const TEXT_VARIANTS: Record<Variant, TextStyle> = {
  display: { fontFamily: fonts.bold, fontSize: 26, lineHeight: 32, letterSpacing: -0.5 },
  title: { fontFamily: fonts.bold, fontSize: 20, lineHeight: 26, letterSpacing: -0.3 },
  heading: { fontFamily: fonts.semibold, fontSize: 16, lineHeight: 22 },
  body: { fontFamily: fonts.regular, fontSize: 15, lineHeight: 22 },
  label: { fontFamily: fonts.medium, fontSize: 13, lineHeight: 18 },
  caption: { fontFamily: fonts.regular, fontSize: 12, lineHeight: 16 },
  mono: { fontFamily: fonts.mono, fontSize: 12, lineHeight: 16, letterSpacing: 0.2 },
};

export function AppText({
  variant = 'body',
  color = colors.ink,
  style,
  ...rest
}: TextProps & { readonly variant?: Variant; readonly color?: string }) {
  return <Text {...rest} style={[TEXT_VARIANTS[variant], { color }, style]} />;
}

type ButtonTone = 'primary' | 'secondary' | 'ghost' | 'danger' | 'onDark';

export function Button({
  label,
  onPress,
  tone = 'primary',
  disabled,
  busy,
  icon,
  style,
  accessibilityHint,
}: {
  readonly label: string;
  readonly onPress: () => void;
  readonly tone?: ButtonTone;
  readonly disabled?: boolean;
  readonly busy?: boolean;
  readonly icon?: ReactNode;
  readonly style?: StyleProp<ViewStyle>;
  readonly accessibilityHint?: string;
}) {
  const inactive = disabled || busy;
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      accessibilityHint={accessibilityHint}
      accessibilityState={{ disabled: !!inactive, busy: !!busy }}
      disabled={inactive}
      onPress={onPress}
      style={({ pressed }) => [
        styles.button,
        buttonTone[tone],
        pressed && !inactive ? buttonPressed[tone] : null,
        inactive ? styles.buttonDisabled : null,
        style,
      ]}
    >
      {busy ? (
        <ActivityIndicator
          color={tone === 'primary' || tone === 'danger' ? colors.white : colors.brand}
        />
      ) : (
        <View style={styles.buttonInner}>
          {icon}
          <AppText variant="heading" color={buttonText[tone]}>
            {label}
          </AppText>
        </View>
      )}
    </Pressable>
  );
}

const buttonTone: Record<ButtonTone, ViewStyle> = {
  primary: { backgroundColor: colors.brand, borderColor: colors.brand },
  secondary: { backgroundColor: colors.white, borderColor: colors.slate300 },
  ghost: { backgroundColor: 'transparent', borderColor: 'transparent' },
  danger: { backgroundColor: colors.white, borderColor: '#f4b4ae' },
  onDark: { backgroundColor: 'rgba(255,255,255,0.08)', borderColor: colors.inkLine },
};
const buttonPressed: Record<ButtonTone, ViewStyle> = {
  primary: { backgroundColor: colors.brandPressed },
  secondary: { backgroundColor: colors.slate100 },
  ghost: { backgroundColor: colors.mist },
  danger: { backgroundColor: colors.dangerSoft },
  onDark: { backgroundColor: 'rgba(255,255,255,0.16)' },
};
const buttonText: Record<ButtonTone, string> = {
  primary: colors.white,
  secondary: colors.ink,
  ghost: colors.brand,
  danger: colors.danger,
  onDark: colors.white,
};

export function ResultChip({
  result,
  compact,
}: {
  readonly result: ItemResult;
  readonly compact?: boolean;
}) {
  const style = RESULT_STYLES[result];
  return (
    <View
      accessibilityLabel={`Result: ${style.label}`}
      style={[
        styles.chip,
        { backgroundColor: style.bg, borderColor: style.border },
        compact ? styles.chipCompact : null,
      ]}
    >
      <View style={[styles.dot, { backgroundColor: style.dot }]} />
      <AppText variant="label" color={style.fg}>
        {style.label}
      </AppText>
    </View>
  );
}

export function ProgressBar({
  percent,
  tone = 'light',
}: {
  readonly percent: number;
  readonly tone?: 'light' | 'dark';
}) {
  const clamped = Math.max(0, Math.min(100, percent));
  return (
    <View
      accessibilityRole="progressbar"
      accessibilityValue={{ min: 0, max: 100, now: clamped }}
      style={[styles.track, tone === 'dark' ? styles.trackDark : null]}
    >
      <View
        style={[
          styles.fill,
          {
            width: `${clamped}%`,
            backgroundColor: tone === 'dark' ? colors.highlight : colors.brand,
          },
        ]}
      />
    </View>
  );
}

const SYNC_COPY: Record<SyncIndicatorState, { label: string; dot: string }> = {
  saved: { label: 'Saved', dot: '#34d399' },
  saving: { label: 'Saving', dot: colors.highlight },
  offline: { label: 'Offline', dot: '#fbbf24' },
  needs_attention: { label: 'Needs attention', dot: '#f87171' },
};

export function SyncPill({
  state,
  pending,
  onPress,
}: {
  readonly state: SyncIndicatorState;
  readonly pending: number;
  readonly onPress?: () => void;
}) {
  const copy = SYNC_COPY[state];
  const label = state === 'offline' && pending > 0 ? `Offline · ${pending} to sync` : copy.label;
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={`Sync status: ${label}`}
      onPress={onPress}
      hitSlop={8}
      style={styles.syncPill}
    >
      {state === 'saving' ? (
        <ActivityIndicator size="small" color={colors.highlight} style={styles.syncSpinner} />
      ) : (
        <View style={[styles.dot, { backgroundColor: copy.dot }]} />
      )}
      <AppText variant="label" color={colors.white}>
        {label}
      </AppText>
    </Pressable>
  );
}

export function Banner({
  tone,
  children,
  action,
}: {
  readonly tone: 'info' | 'warning' | 'danger';
  readonly children: ReactNode;
  readonly action?: ReactNode;
}) {
  const palette =
    tone === 'danger'
      ? { bg: colors.dangerSoft, fg: colors.danger, border: '#f4b4ae' }
      : tone === 'warning'
        ? { bg: colors.warningSoft, fg: colors.warning, border: '#f3d48b' }
        : { bg: colors.mist, fg: '#163a9e', border: colors.brandSoft };
  return (
    <View
      accessibilityRole="alert"
      style={[styles.banner, { backgroundColor: palette.bg, borderColor: palette.border }]}
    >
      <AppText variant="label" color={palette.fg} style={styles.bannerText}>
        {children}
      </AppText>
      {action}
    </View>
  );
}

export function Card({
  children,
  style,
}: {
  readonly children: ReactNode;
  readonly style?: StyleProp<ViewStyle>;
}) {
  return <View style={[styles.card, style]}>{children}</View>;
}

export function SectionLabel({ children }: { readonly children: ReactNode }) {
  return (
    <AppText variant="label" color={colors.slate500} style={styles.sectionLabel}>
      {children}
    </AppText>
  );
}

const styles = StyleSheet.create({
  button: {
    minHeight: 48,
    borderRadius: radius.md,
    borderWidth: 1,
    paddingHorizontal: space.lg,
    alignItems: 'center',
    justifyContent: 'center',
  },
  buttonInner: { flexDirection: 'row', alignItems: 'center', gap: space.sm },
  buttonDisabled: { opacity: 0.55 },
  chip: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    borderWidth: 1,
    borderRadius: radius.pill,
    paddingHorizontal: 10,
    paddingVertical: 4,
    alignSelf: 'flex-start',
  },
  chipCompact: { paddingHorizontal: 8, paddingVertical: 2 },
  dot: { width: 7, height: 7, borderRadius: 4 },
  track: { height: 6, borderRadius: 3, backgroundColor: colors.slate200, overflow: 'hidden' },
  trackDark: { backgroundColor: colors.inkLine },
  fill: { height: '100%', borderRadius: 3 },
  syncPill: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 7,
    paddingHorizontal: 11,
    paddingVertical: 6,
    borderRadius: radius.pill,
    backgroundColor: 'rgba(255,255,255,0.08)',
    borderWidth: 1,
    borderColor: colors.inkLine,
  },
  syncSpinner: { transform: [{ scale: 0.7 }], width: 10, height: 10 },
  banner: {
    borderWidth: 1,
    borderRadius: radius.md,
    padding: space.md,
    gap: space.sm,
  },
  bannerText: { flexShrink: 1 },
  card: {
    backgroundColor: colors.white,
    borderRadius: radius.lg,
    borderWidth: 1,
    borderColor: colors.slate200,
    padding: space.lg,
    shadowColor: colors.ink,
    shadowOpacity: 0.05,
    shadowRadius: 8,
    shadowOffset: { width: 0, height: 2 },
    elevation: 1,
  },
  sectionLabel: { marginBottom: space.sm },
});

import { router } from 'expo-router';
import { Pressable, StyleSheet, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { useSession } from '../state/session';
import { useSync } from '../state/sync';
import { colors, space } from '../theme';
import { AppText, SyncPill } from './ui';

import type { ReactNode } from 'react';

/** Navy header band shared by the signed-in screens, with the sync indicator (FR-37). */
export function TopBand({
  onBack,
  backLabel,
  children,
}: {
  readonly onBack?: () => void;
  readonly backLabel?: string;
  readonly children?: ReactNode;
}) {
  const insets = useSafeAreaInsets();
  const { me } = useSession();
  const { indicator, counts } = useSync();
  const initials = (me?.user.name ?? '?')
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase())
    .join('');

  return (
    <View style={[styles.band, { paddingTop: insets.top + space.sm }]}>
      <View style={styles.row}>
        {onBack ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={backLabel ? `Back to ${backLabel}` : 'Back'}
            onPress={onBack}
            hitSlop={10}
            style={styles.back}
          >
            <AppText variant="heading" color={colors.brandSoft}>
              ‹ {backLabel ?? 'Back'}
            </AppText>
          </Pressable>
        ) : (
          <AppText variant="label" color={colors.slate300} numberOfLines={1} style={styles.org}>
            {me?.organization.name ?? 'AuditDeck'}
          </AppText>
        )}
        <View style={styles.right}>
          <SyncPill
            state={indicator}
            pending={counts.pendingEdits + counts.pendingUploads}
            onPress={() => router.push('/account')}
          />
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Account and sync"
            onPress={() => router.push('/account')}
            style={styles.avatar}
            hitSlop={6}
          >
            <AppText variant="label" color={colors.white}>
              {initials || '?'}
            </AppText>
          </Pressable>
        </View>
      </View>
      {children}
    </View>
  );
}

const styles = StyleSheet.create({
  band: {
    backgroundColor: colors.ink,
    paddingHorizontal: space.lg,
    paddingBottom: space.lg,
    gap: space.md,
  },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: space.md,
    minHeight: 36,
  },
  back: { paddingVertical: 4, flexShrink: 1 },
  org: { flexShrink: 1 },
  right: { flexDirection: 'row', alignItems: 'center', gap: space.sm },
  avatar: {
    width: 34,
    height: 34,
    borderRadius: 17,
    backgroundColor: colors.brand,
    alignItems: 'center',
    justifyContent: 'center',
  },
});

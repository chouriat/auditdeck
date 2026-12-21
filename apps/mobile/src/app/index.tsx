import { router } from 'expo-router';
import { useMemo, useState } from 'react';
import { FlatList, Pressable, RefreshControl, StyleSheet, View } from 'react-native';

import { isAuditChecklistEditable } from '@auditdeck/core';

import { TopBand } from '../components/top-band';
import { AppText, Banner } from '../components/ui';
import { useAuditList } from '../state/audits';
import { useSession } from '../state/session';
import { AUDIT_STATUS_LABELS, colors, radius, space } from '../theme';

import type { AuditSummaryResponse } from '@auditdeck/api-client';

type Filter = 'active' | 'all';

export default function AuditListScreen() {
  const { me } = useSession();
  const { audits, loading, error, refresh } = useAuditList();
  const [filter, setFilter] = useState<Filter>('active');

  const shown = useMemo(
    () => (filter === 'active' ? audits.filter((a) => isAuditChecklistEditable(a.status)) : audits),
    [audits, filter],
  );
  const activeCount = audits.filter((a) => isAuditChecklistEditable(a.status)).length;
  const firstName = me?.user.name.split(/\s+/)[0] ?? '';

  return (
    <View style={styles.root}>
      <TopBand>
        <View style={styles.hero}>
          <AppText variant="display" color={colors.white}>
            {firstName ? `Hello, ${firstName}` : 'Your audits'}
          </AppText>
          <AppText color={colors.slate300}>
            {activeCount === 1 ? '1 open audit' : `${activeCount} open audits`}
          </AppText>
        </View>
        <View style={styles.segment} accessibilityRole="tablist">
          {(['active', 'all'] as const).map((key) => {
            const selected = filter === key;
            return (
              <Pressable
                key={key}
                accessibilityRole="tab"
                accessibilityState={{ selected }}
                onPress={() => setFilter(key)}
                style={[styles.segmentItem, selected ? styles.segmentSelected : null]}
              >
                <AppText variant="label" color={selected ? colors.ink : colors.slate300}>
                  {key === 'active' ? 'Open' : 'All audits'}
                </AppText>
              </Pressable>
            );
          })}
        </View>
      </TopBand>

      <FlatList
        data={shown}
        keyExtractor={(a) => a.id}
        contentContainerStyle={styles.list}
        refreshControl={
          <RefreshControl
            refreshing={loading}
            onRefresh={() => void refresh()}
            tintColor={colors.brand}
          />
        }
        ListHeaderComponent={error ? <Banner tone="warning">{error}</Banner> : undefined}
        ListEmptyComponent={
          loading ? undefined : (
            <View style={styles.empty}>
              <AppText variant="heading">No audits here yet</AppText>
              <AppText color={colors.slate600} style={styles.emptyText}>
                Audits you lead or are assigned to appear here. Create them in AuditDeck on the web.
              </AppText>
            </View>
          )
        }
        renderItem={({ item }) => <AuditCard audit={item} />}
        ItemSeparatorComponent={() => <View style={{ height: space.md }} />}
      />
    </View>
  );
}

function AuditCard({ audit }: { readonly audit: AuditSummaryResponse }) {
  const editable = isAuditChecklistEditable(audit.status);
  const target = audit.targets[0];
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={`${audit.title}, ${AUDIT_STATUS_LABELS[audit.status] ?? audit.status}`}
      onPress={() => router.push({ pathname: '/audits/[auditId]', params: { auditId: audit.id } })}
      style={({ pressed }) => [styles.card, pressed ? styles.cardPressed : null]}
    >
      <View style={styles.cardTop}>
        <View style={[styles.status, editable ? styles.statusActive : null]}>
          <AppText variant="label" color={editable ? '#163a9e' : colors.slate600}>
            {AUDIT_STATUS_LABELS[audit.status] ?? audit.status}
          </AppText>
        </View>
        <AppText variant="caption" color={colors.slate500}>
          {audit.itemCount} checks
        </AppText>
      </View>
      <AppText variant="heading" numberOfLines={2}>
        {audit.title}
      </AppText>
      <AppText variant="label" color={colors.slate600} numberOfLines={1}>
        {audit.auditee.name}
        {target ? ` · ${target.name}` : ''}
        {audit.targets.length > 1 ? ` +${audit.targets.length - 1}` : ''}
      </AppText>
      <View style={styles.cardFoot}>
        <AppText variant="caption" color={colors.slate500}>
          Lead: {audit.lead.name}
        </AppText>
        <AppText variant="label" color={colors.brand}>
          Open
        </AppText>
      </View>
    </Pressable>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: colors.paper },
  hero: { gap: 2, marginTop: space.sm },
  segment: {
    flexDirection: 'row',
    backgroundColor: colors.inkDeep,
    borderRadius: radius.md,
    padding: 3,
    alignSelf: 'flex-start',
  },
  segmentItem: { paddingHorizontal: 14, paddingVertical: 7, borderRadius: 8 },
  segmentSelected: { backgroundColor: colors.white },
  list: { padding: space.lg, paddingBottom: space.xxl * 2, gap: space.md },
  card: {
    backgroundColor: colors.white,
    borderRadius: radius.lg,
    borderWidth: 1,
    borderColor: colors.slate200,
    padding: space.lg,
    gap: 6,
    shadowColor: colors.ink,
    shadowOpacity: 0.05,
    shadowRadius: 10,
    shadowOffset: { width: 0, height: 3 },
    elevation: 1,
  },
  cardPressed: { backgroundColor: colors.slate100 },
  cardTop: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 2,
  },
  status: {
    borderRadius: radius.pill,
    paddingHorizontal: 10,
    paddingVertical: 3,
    backgroundColor: colors.slate100,
  },
  statusActive: { backgroundColor: colors.mist },
  cardFoot: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginTop: space.sm,
    paddingTop: space.sm,
    borderTopWidth: 1,
    borderTopColor: colors.slate100,
  },
  empty: { alignItems: 'center', padding: space.xxl, gap: space.sm },
  emptyText: { textAlign: 'center' },
});

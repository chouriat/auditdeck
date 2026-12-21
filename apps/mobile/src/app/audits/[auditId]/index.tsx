import { router, useLocalSearchParams } from 'expo-router';
import { useMemo, useState } from 'react';
import { Pressable, RefreshControl, ScrollView, SectionList, StyleSheet, View } from 'react-native';

import { buildChecklistSections, progress } from '@auditdeck/core';

import { TopBand } from '../../../components/top-band';
import { AppText, Banner, ProgressBar, ResultChip } from '../../../components/ui';
import { canEditChecklist } from '../../../lib/permissions';
import { useAuditWorkspace } from '../../../state/audits';
import { useSession } from '../../../state/session';
import { AUDIT_STATUS_LABELS, colors, fonts, radius, space } from '../../../theme';

import type { AuditItemResponse } from '@auditdeck/api-client';

type Filter = 'all' | 'todo' | 'failed' | 'unsynced';

const FILTERS: ReadonlyArray<{ key: Filter; label: string }> = [
  { key: 'all', label: 'All' },
  { key: 'todo', label: 'To do' },
  { key: 'failed', label: 'Fail or partial' },
  { key: 'unsynced', label: 'Not synced' },
];

interface Section {
  readonly key: string;
  readonly number: number;
  readonly title: string;
  readonly done: number;
  readonly total: number;
  readonly data: readonly AuditItemResponse[];
}

export default function WorkspaceScreen() {
  const { auditId } = useLocalSearchParams<{ auditId: string }>();
  const { me } = useSession();
  const { detail, items, queuedEdits, uploads, loading, error, refresh } =
    useAuditWorkspace(auditId);
  const [filter, setFilter] = useState<Filter>('all');

  const unsyncedIds = useMemo(
    () => new Set([...queuedEdits.map((e) => e.itemId), ...uploads.map((u) => u.itemId)]),
    [queuedEdits, uploads],
  );

  const sections = useMemo<Section[]>(() => {
    if (!detail) return [];
    const built = buildChecklistSections(
      detail.audit.templates.map((t) => t.content),
      items,
    );
    const matches = (item: AuditItemResponse) =>
      filter === 'all' ||
      (filter === 'todo' && item.result === 'NOT_STARTED') ||
      (filter === 'failed' && (item.result === 'FAIL' || item.result === 'PARTIAL')) ||
      (filter === 'unsynced' && unsyncedIds.has(item.id));
    return built.templates.flatMap((tpl) =>
      tpl.areas
        .filter((area) => area.hasApplicableItems)
        .map((area) => {
          const areaItems = area.items as readonly AuditItemResponse[];
          return {
            key: `${tpl.templateKey}:${area.areaKey}`,
            number: area.number,
            title: area.title,
            done: areaItems.filter((i) => i.result !== 'NOT_STARTED').length,
            total: areaItems.length,
            data: areaItems.filter(matches),
          };
        })
        .filter((section) => section.data.length > 0),
    );
  }, [detail, items, filter, unsyncedIds]);

  const overall = useMemo(() => progress(items).overall, [items]);
  const failed = items.filter((i) => i.result === 'FAIL').length;
  const editable = detail ? canEditChecklist(detail.audit, me) : false;

  return (
    <View style={styles.root}>
      <TopBand onBack={() => router.back()} backLabel="Audits">
        {detail ? (
          <View style={styles.hero}>
            <AppText variant="caption" color={colors.slate300}>
              {detail.audit.auditee.name} ·{' '}
              {AUDIT_STATUS_LABELS[detail.audit.status] ?? detail.audit.status}
            </AppText>
            <AppText variant="title" color={colors.white} numberOfLines={3}>
              {detail.audit.title}
            </AppText>
            <View style={styles.stats}>
              <Stat value={`${overall.percent}%`} label="complete" />
              <Stat value={`${overall.completed}/${overall.total}`} label="checks done" />
              <Stat value={String(failed)} label={failed === 1 ? 'failed' : 'failed'} />
            </View>
            <ProgressBar percent={overall.percent} tone="dark" />
          </View>
        ) : (
          <AppText variant="title" color={colors.white}>
            Loading audit
          </AppText>
        )}
      </TopBand>

      <View style={styles.filterBar}>
        <ScrollView
          horizontal
          showsHorizontalScrollIndicator={false}
          contentContainerStyle={styles.filters}
        >
          {FILTERS.map(({ key, label }) => {
            const selected = filter === key;
            const count = key === 'unsynced' ? unsyncedIds.size : null;
            return (
              <Pressable
                key={key}
                accessibilityRole="button"
                accessibilityState={{ selected }}
                onPress={() => setFilter(key)}
                style={[styles.filter, selected ? styles.filterSelected : null]}
              >
                <AppText variant="label" color={selected ? colors.white : colors.slate700}>
                  {label}
                  {count ? ` · ${count}` : ''}
                </AppText>
              </Pressable>
            );
          })}
        </ScrollView>
      </View>

      <SectionList
        sections={sections}
        keyExtractor={(item) => item.id}
        stickySectionHeadersEnabled={false}
        contentContainerStyle={styles.list}
        refreshControl={
          <RefreshControl
            refreshing={loading}
            onRefresh={() => void refresh()}
            tintColor={colors.brand}
          />
        }
        ListHeaderComponent={
          <View style={styles.listHeader}>
            {error ? <Banner tone="warning">{error}</Banner> : null}
            {detail && !editable ? (
              <Banner tone="info">
                You can read this checklist. Only the lead and assigned auditors can change it, and
                only while the audit is in progress or in review.
              </Banner>
            ) : null}
          </View>
        }
        renderSectionHeader={({ section }) => (
          <View style={styles.sectionHeader}>
            <AppText variant="mono" color={colors.slate500}>
              {String(section.number).padStart(2, '0')}
            </AppText>
            <AppText variant="heading" style={styles.sectionTitle} numberOfLines={2}>
              {section.title}
            </AppText>
            <AppText variant="caption" color={colors.slate500}>
              {section.done}/{section.total}
            </AppText>
          </View>
        )}
        renderItem={({ item, index, section }) => (
          <ItemRow
            item={item}
            unsynced={unsyncedIds.has(item.id)}
            first={index === 0}
            last={index === section.data.length - 1}
          />
        )}
        ListEmptyComponent={
          detail && !loading ? (
            <View style={styles.empty}>
              <AppText color={colors.slate600}>No checks match this filter.</AppText>
            </View>
          ) : undefined
        }
      />
    </View>
  );
}

function Stat({ value, label }: { readonly value: string; readonly label: string }) {
  return (
    <View style={styles.stat}>
      <AppText variant="heading" color={colors.white}>
        {value}
      </AppText>
      <AppText variant="caption" color={colors.slate300}>
        {label}
      </AppText>
    </View>
  );
}

function ItemRow({
  item,
  unsynced,
  first,
  last,
}: {
  readonly item: AuditItemResponse;
  readonly unsynced: boolean;
  readonly first: boolean;
  readonly last: boolean;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={`${item.itemKey} ${item.title}`}
      onPress={() =>
        router.push({
          pathname: '/audits/[auditId]/[itemId]',
          params: { auditId: item.auditId, itemId: item.id },
        })
      }
      style={({ pressed }) => [
        styles.row,
        first ? styles.rowFirst : null,
        last ? styles.rowLast : styles.rowDivider,
        pressed ? styles.rowPressed : null,
      ]}
    >
      <View style={styles.rowMain}>
        <AppText style={styles.itemKey} color={colors.slate500}>
          {item.itemKey}
        </AppText>
        <AppText variant="body" numberOfLines={2}>
          {item.title}
        </AppText>
      </View>
      <View style={styles.rowSide}>
        <ResultChip result={item.result} compact />
        {unsynced ? (
          <AppText variant="caption" color={colors.warning}>
            Not synced
          </AppText>
        ) : null}
      </View>
    </Pressable>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: colors.paper },
  hero: { gap: space.sm },
  stats: { flexDirection: 'row', gap: space.xl, marginTop: space.xs },
  stat: { gap: 0 },
  filterBar: {
    backgroundColor: colors.white,
    borderBottomWidth: 1,
    borderBottomColor: colors.slate200,
  },
  filters: { paddingHorizontal: space.lg, paddingVertical: space.md, gap: space.sm },
  filter: {
    borderRadius: radius.pill,
    borderWidth: 1,
    borderColor: colors.slate300,
    paddingHorizontal: 14,
    paddingVertical: 7,
    backgroundColor: colors.white,
  },
  filterSelected: { backgroundColor: colors.ink, borderColor: colors.ink },
  list: { paddingHorizontal: space.lg, paddingBottom: space.xxl * 2 },
  listHeader: { gap: space.md, paddingTop: space.lg },
  sectionHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: space.sm,
    paddingTop: space.xl,
    paddingBottom: space.sm,
  },
  sectionTitle: { flex: 1 },
  row: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: space.md,
    paddingHorizontal: space.lg,
    paddingVertical: 14,
    backgroundColor: colors.white,
    borderLeftWidth: 1,
    borderRightWidth: 1,
    borderColor: colors.slate200,
  },
  rowFirst: { borderTopWidth: 1, borderTopLeftRadius: radius.lg, borderTopRightRadius: radius.lg },
  rowLast: {
    borderBottomWidth: 1,
    borderBottomLeftRadius: radius.lg,
    borderBottomRightRadius: radius.lg,
  },
  rowDivider: { borderBottomWidth: 1, borderBottomColor: colors.slate100 },
  rowPressed: { backgroundColor: colors.slate100 },
  rowMain: { flex: 1, gap: 2 },
  rowSide: { alignItems: 'flex-end', gap: 4 },
  itemKey: { fontFamily: fonts.mono, fontSize: 12, lineHeight: 16 },
  empty: { alignItems: 'center', padding: space.xxl },
});

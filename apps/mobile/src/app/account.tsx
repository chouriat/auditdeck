import { router } from 'expo-router';
import { useCallback, useEffect, useState } from 'react';
import { Alert, Platform, ScrollView, StyleSheet, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { AppText, Banner, Button, Card, SectionLabel } from '../components/ui';
import { useServices, useSession } from '../state/session';
import { useSync } from '../state/sync';
import { colors, RESULT_STYLES, space } from '../theme';

import type { StoredConflict, StoredItemEdit } from '../lib/local-store';

const ROLE_LABELS: Record<string, string> = {
  OWNER: 'Owner',
  LEAD_AUDITOR: 'Lead auditor',
  AUDITOR: 'Auditor',
  VIEWER: 'Viewer',
  AUDITEE_RESPONDER: 'Auditee responder',
};

function describeValue(field: string, value: string | null): string {
  if (field === 'result') {
    return value && value in RESULT_STYLES
      ? RESULT_STYLES[value as keyof typeof RESULT_STYLES].label
      : 'Not started';
  }
  if (!value) return 'no notes';
  return `“${value.length > 60 ? `${value.slice(0, 60)}…` : value}”`;
}

export default function AccountScreen() {
  const insets = useSafeAreaInsets();
  const services = useServices();
  const { me, signOut } = useSession();
  const { counts, online, syncing, lastSyncedAt, requestSync, revision, touch } = useSync();
  const [conflicts, setConflicts] = useState<readonly StoredConflict[]>([]);
  const [parked, setParked] = useState<readonly StoredItemEdit[]>([]);
  const [signingOut, setSigningOut] = useState(false);

  const load = useCallback(async () => {
    setConflicts(await services.store.listUnacknowledgedConflicts());
    setParked((await services.store.listItemEdits()).filter((e) => e.rejected));
  }, [services]);

  useEffect(() => {
    void load();
  }, [load, revision]);

  const pending = counts.pendingEdits + counts.pendingUploads;

  function confirmSignOut() {
    const doSignOut = async () => {
      setSigningOut(true);
      await signOut();
    };
    const message =
      pending > 0
        ? `${pending} change${pending === 1 ? '' : 's'} on this device ha${pending === 1 ? 's' : 've'} not reached the server yet and will be lost. Sign out anyway?`
        : 'Signing out removes the saved audits and the session key from this device.';
    if (Platform.OS === 'web') {
      void doSignOut();
      return;
    }
    Alert.alert('Sign out?', message, [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Sign out', style: 'destructive', onPress: () => void doSignOut() },
    ]);
  }

  return (
    <View style={styles.root}>
      <View style={[styles.header, { paddingTop: insets.top + space.md }]}>
        <AppText variant="title" color={colors.white}>
          Account and sync
        </AppText>
        <Button label="Done" tone="onDark" onPress={() => router.back()} style={styles.done} />
      </View>
      <ScrollView
        contentContainerStyle={[styles.body, { paddingBottom: insets.bottom + space.xxl }]}
      >
        <Card style={styles.gap}>
          <AppText variant="heading">{me?.user.name}</AppText>
          <AppText color={colors.slate600}>{me?.user.email}</AppText>
          <AppText variant="label" color={colors.slate600}>
            {me?.organization.name} ·{' '}
            {ROLE_LABELS[me?.membership.role ?? ''] ?? me?.membership.role}
          </AppText>
          <AppText variant="caption" color={colors.slate500}>
            Server: {new URL(services.serverUrl).host}
          </AppText>
        </Card>

        <Card style={styles.gap}>
          <SectionLabel>Sync</SectionLabel>
          <Row label="Connection" value={online ? 'Online' : 'Offline'} />
          <Row label="Check changes waiting" value={String(counts.pendingEdits)} />
          <Row label="Photos waiting" value={String(counts.pendingUploads)} />
          <Row
            label="Last sync"
            value={
              lastSyncedAt
                ? lastSyncedAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
                : 'Not yet'
            }
          />
          <Button
            label={syncing ? 'Syncing' : 'Sync now'}
            onPress={() => void requestSync()}
            disabled={!online}
            busy={syncing}
          />
          {!online ? (
            <AppText variant="caption" color={colors.slate500}>
              Changes are kept on this device and sent when you are back online.
            </AppText>
          ) : null}
        </Card>

        {conflicts.length > 0 ? (
          <Card style={styles.gap}>
            <SectionLabel>Changed by someone else</SectionLabel>
            <AppText variant="caption" color={colors.slate600}>
              These checks were edited on the server while you were offline. Your value was kept, as
              the latest change wins. The audit's activity feed shows both.
            </AppText>
            {conflicts.map((c) => (
              <View key={c.id} style={styles.conflict}>
                <AppText variant="label">
                  {c.itemKey} · {c.itemTitle}
                </AppText>
                <AppText variant="caption" color={colors.slate600}>
                  {c.field === 'result' ? 'Result' : 'Notes'}:{' '}
                  {describeValue(c.field, c.serverValue)} on the server, replaced by your{' '}
                  {describeValue(c.field, c.localValue)}.
                </AppText>
              </View>
            ))}
            <Button
              label="Got it"
              tone="secondary"
              onPress={() => {
                void services.store.acknowledgeConflicts().then(() => {
                  touch();
                  void load();
                });
              }}
            />
          </Card>
        ) : null}

        {parked.length > 0 ? (
          <Card style={styles.gap}>
            <SectionLabel>Not accepted by the server</SectionLabel>
            {parked.map((edit) => (
              <View key={edit.seq} style={styles.conflict}>
                <AppText variant="label">
                  {edit.field === 'result' ? 'Result' : 'Notes'}:{' '}
                  {describeValue(edit.field, edit.value)}
                </AppText>
                <AppText variant="caption" color={colors.danger}>
                  {edit.lastError}
                </AppText>
                <Button
                  label="Discard this change"
                  tone="danger"
                  onPress={() => {
                    void services.store.discardRejectedEdits(edit.auditId, edit.itemId).then(touch);
                  }}
                />
              </View>
            ))}
          </Card>
        ) : null}

        {pending > 0 ? (
          <Banner tone="warning">
            Stay signed in until everything is synced. Signing out deletes unsynced changes.
          </Banner>
        ) : null}
        <Button label="Sign out" tone="danger" onPress={confirmSignOut} busy={signingOut} />
      </ScrollView>
    </View>
  );
}

function Row({ label, value }: { readonly label: string; readonly value: string }) {
  return (
    <View style={styles.row}>
      <AppText color={colors.slate600}>{label}</AppText>
      <AppText variant="heading">{value}</AppText>
    </View>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: colors.paper },
  header: {
    backgroundColor: colors.ink,
    paddingHorizontal: space.lg,
    paddingBottom: space.lg,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  done: { minHeight: 38 },
  body: { padding: space.lg, gap: space.md },
  gap: { gap: space.md },
  row: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' },
  conflict: {
    gap: 4,
    paddingTop: space.sm,
    borderTopWidth: 1,
    borderTopColor: colors.slate100,
  },
});

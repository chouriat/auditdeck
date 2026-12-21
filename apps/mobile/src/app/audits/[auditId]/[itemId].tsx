import * as ImagePicker from 'expo-image-picker';
import { router, useLocalSearchParams } from 'expo-router';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert,
  KeyboardAvoidingView,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  TextInput,
  View,
} from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { MAX_LONG_TEXT_LENGTH, selectAdjacentItemId, type ItemResult } from '@auditdeck/core';

import { TopBand } from '../../../components/top-band';
import { AppText, Button, Card, SectionLabel } from '../../../components/ui';
import { canEditChecklist, canUploadEvidence, evidenceFileName } from '../../../lib/permissions';
import { storeCapturedPhoto } from '../../../platform/evidence-files';
import { useAuditWorkspace } from '../../../state/audits';
import { useSession } from '../../../state/session';
import { useSync } from '../../../state/sync';
import { colors, fonts, PICKABLE_RESULTS, radius, RESULT_STYLES, space } from '../../../theme';

import type { AuditItemResponse } from '@auditdeck/api-client';

const NOTES_DEBOUNCE_MS = 1_200;

export default function CheckDetailScreen() {
  const { auditId, itemId } = useLocalSearchParams<{ auditId: string; itemId: string }>();
  const insets = useSafeAreaInsets();
  const { me } = useSession();
  const { detail, items, queuedEdits, uploads } = useAuditWorkspace(auditId);
  const { recordResult, recordNotes, addPhoto } = useSync();
  const item = items.find((i) => i.id === itemId) ?? null;

  const editable = detail ? canEditChecklist(detail.audit, me) : false;
  const canPhoto = detail ? canUploadEvidence(detail.audit, me) : false;
  const ids = useMemo(() => items.map((i) => i.id), [items]);
  const index = ids.indexOf(itemId);
  const areaTitle = useMemo(() => {
    if (!detail || !item) return null;
    for (const tpl of detail.audit.templates) {
      const area = tpl.content.areas.find((a) => a.key === item.areaKey);
      if (area) return `${String(area.number).padStart(2, '0')} · ${area.title}`;
    }
    return null;
  }, [detail, item]);

  const itemUploads = uploads.filter((u) => u.itemId === itemId);
  const unsyncedFields = new Set(
    queuedEdits.filter((e) => e.itemId === itemId).map((e) => e.field),
  );

  function go(direction: 'next' | 'prev') {
    const target = selectAdjacentItemId(ids, itemId, direction);
    if (target && target !== itemId) {
      router.replace({
        pathname: '/audits/[auditId]/[itemId]',
        params: { auditId, itemId: target },
      });
    }
  }

  async function takePhoto(current: AuditItemResponse) {
    const permission = await ImagePicker.requestCameraPermissionsAsync();
    if (!permission.granted) {
      Alert.alert(
        'Camera access is off',
        'Allow camera access for AuditDeck in Settings to attach photos.',
      );
      return;
    }
    const result = await ImagePicker.launchCameraAsync({
      mediaTypes: ['images'],
      quality: 0.7,
      exif: false,
      allowsEditing: false,
    });
    if (result.canceled || !result.assets[0]) {
      return;
    }
    const asset = result.assets[0];
    try {
      const photo = await storeCapturedPhoto(asset.uri, asset.mimeType);
      const name = evidenceFileName(
        current.itemKey,
        new Date(),
        photo.contentType === 'image/png' ? 'png' : 'jpg',
      );
      await addPhoto(current, photo, name);
    } catch (err) {
      Alert.alert('Photo not saved', err instanceof Error ? err.message : 'Please try again.');
    }
  }

  if (!item) {
    return (
      <View style={styles.root}>
        <TopBand onBack={() => router.back()} backLabel="Checklist" />
        <View style={styles.missing}>
          <AppText color={colors.slate600}>
            This check is not on this device yet. Pull to refresh the checklist.
          </AppText>
        </View>
      </View>
    );
  }

  return (
    <KeyboardAvoidingView
      style={styles.root}
      behavior={Platform.OS === 'ios' ? 'padding' : undefined}
    >
      <TopBand onBack={() => router.back()} backLabel="Checklist">
        <View style={styles.hero}>
          <View style={styles.heroMeta}>
            <View style={styles.keyTag}>
              <AppText style={styles.keyText} color={colors.brandSoft}>
                {item.itemKey}
              </AppText>
            </View>
            {areaTitle ? (
              <AppText
                variant="caption"
                color={colors.slate300}
                numberOfLines={1}
                style={styles.flex}
              >
                {areaTitle}
              </AppText>
            ) : null}
          </View>
          <AppText variant="title" color={colors.white}>
            {item.title}
          </AppText>
        </View>
      </TopBand>

      <ScrollView contentContainerStyle={styles.body} keyboardShouldPersistTaps="handled">
        <Card style={styles.gap}>
          <View style={styles.rowBetween}>
            <SectionLabel>Result</SectionLabel>
            {unsyncedFields.has('result') ? (
              <AppText variant="caption" color={colors.warning}>
                Saved on this device
              </AppText>
            ) : null}
          </View>
          <View style={styles.results}>
            {PICKABLE_RESULTS.map((result) => (
              <ResultButton
                key={result}
                result={result}
                selected={item.result === result}
                disabled={!editable}
                onPress={() => {
                  if (item.result !== result) void recordResult(item, result);
                }}
              />
            ))}
          </View>
          {item.result === 'FAIL' || item.result === 'PARTIAL' ? (
            <AppText variant="caption" color={colors.slate600}>
              Record the finding for this check in AuditDeck on the web, where risk and remediation
              are rated.
            </AppText>
          ) : null}
        </Card>

        <NotesCard
          key={item.id}
          item={item}
          editable={editable}
          unsynced={unsyncedFields.has('notes')}
          onSave={(notes) => recordNotes(item, notes)}
        />

        <Card style={styles.gap}>
          <View style={styles.rowBetween}>
            <SectionLabel>Evidence</SectionLabel>
            <AppText variant="caption" color={colors.slate500}>
              {item.evidenceCount} on the server
            </AppText>
          </View>
          {itemUploads.map((upload) => (
            <View key={upload.id} style={styles.upload}>
              <View
                style={[
                  styles.uploadDot,
                  { backgroundColor: upload.rejected ? colors.danger : '#fbbf24' },
                ]}
              />
              <View style={styles.flex}>
                <AppText variant="label" numberOfLines={1}>
                  {upload.fileName}
                </AppText>
                <AppText
                  variant="caption"
                  color={upload.rejected ? colors.danger : colors.slate600}
                >
                  {upload.rejected
                    ? (upload.lastError ?? 'The server refused this photo.')
                    : upload.attempts > 0
                      ? 'Waiting to upload, will retry'
                      : 'Waiting to upload'}
                </AppText>
              </View>
            </View>
          ))}
          {canPhoto ? (
            <Button
              label="Take a photo"
              tone="secondary"
              onPress={() => void takePhoto(item)}
              accessibilityHint="Opens the camera. The photo is attached to this check as internal evidence."
            />
          ) : null}
          <AppText variant="caption" color={colors.slate500}>
            Photos are attached as internal evidence and hidden from viewers until a lead shares
            them. They stay in the app, not in your photo library, and are deleted from the device
            once uploaded.
          </AppText>
        </Card>

        <Guidance item={item} />
      </ScrollView>

      <View style={[styles.pager, { paddingBottom: insets.bottom + space.sm }]}>
        <Button
          label="Previous"
          tone="secondary"
          onPress={() => go('prev')}
          disabled={index <= 0}
          style={styles.flex}
        />
        <AppText variant="caption" color={colors.slate500}>
          {index + 1} of {ids.length}
        </AppText>
        <Button
          label="Next"
          onPress={() => go('next')}
          disabled={index < 0 || index >= ids.length - 1}
          style={styles.flex}
        />
      </View>
    </KeyboardAvoidingView>
  );
}

function ResultButton({
  result,
  selected,
  disabled,
  onPress,
}: {
  readonly result: ItemResult;
  readonly selected: boolean;
  readonly disabled: boolean;
  readonly onPress: () => void;
}) {
  const style = RESULT_STYLES[result];
  return (
    <Pressable
      accessibilityRole="radio"
      accessibilityLabel={style.label}
      accessibilityState={{ selected, disabled }}
      disabled={disabled}
      onPress={onPress}
      style={({ pressed }) => [
        styles.resultButton,
        selected
          ? { backgroundColor: style.bg, borderColor: style.dot, borderWidth: 2 }
          : { borderColor: colors.slate300 },
        pressed && !disabled ? { backgroundColor: style.bg } : null,
        disabled && !selected ? styles.disabled : null,
      ]}
    >
      <View style={[styles.resultDot, { backgroundColor: style.dot }]} />
      <AppText variant="label" color={selected ? style.fg : colors.slate700}>
        {style.label}
      </AppText>
    </Pressable>
  );
}

function NotesCard({
  item,
  editable,
  unsynced,
  onSave,
}: {
  readonly item: AuditItemResponse;
  readonly editable: boolean;
  readonly unsynced: boolean;
  readonly onSave: (notes: string | null) => Promise<void>;
}) {
  const [draft, setDraft] = useState(item.notes ?? '');
  const lastSaved = useRef(item.notes ?? '');
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  function flush(value: string) {
    if (timer.current) {
      clearTimeout(timer.current);
      timer.current = null;
    }
    if (value === lastSaved.current) return;
    lastSaved.current = value;
    void onSave(value.trim().length === 0 ? null : value);
  }

  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current);
    },
    [],
  );

  return (
    <Card style={styles.gap}>
      <View style={styles.rowBetween}>
        <SectionLabel>Notes</SectionLabel>
        {unsynced ? (
          <AppText variant="caption" color={colors.warning}>
            Saved on this device
          </AppText>
        ) : null}
      </View>
      <TextInput
        value={draft}
        editable={editable}
        multiline
        maxLength={MAX_LONG_TEXT_LENGTH}
        onChangeText={(value) => {
          setDraft(value);
          if (timer.current) clearTimeout(timer.current);
          timer.current = setTimeout(() => flush(value), NOTES_DEBOUNCE_MS);
        }}
        onBlur={() => flush(draft)}
        placeholder={
          editable ? 'What did you observe? Where, and how did you test it?' : 'No notes'
        }
        placeholderTextColor={colors.slate400}
        style={[styles.notes, !editable ? styles.notesReadOnly : null]}
        accessibilityLabel="Notes"
        textAlignVertical="top"
      />
    </Card>
  );
}

function Guidance({ item }: { readonly item: AuditItemResponse }) {
  const g = item.guidance;
  return (
    <Card style={styles.gap}>
      <SectionLabel>How to test</SectionLabel>
      {g.howToTest.map((step, i) => (
        <View key={`${i}-${step.slice(0, 12)}`} style={styles.step}>
          <View style={styles.stepNumber}>
            <AppText variant="label" color={colors.brand}>
              {i + 1}
            </AppText>
          </View>
          <AppText style={styles.flex}>{step}</AppText>
        </View>
      ))}
      {g.passCriteria ? (
        <View style={styles.passBox}>
          <AppText variant="label" color={colors.success}>
            Passes when
          </AppText>
          <AppText color={colors.ink}>{g.passCriteria}</AppText>
        </View>
      ) : null}
      {g.why ? (
        <View style={styles.gapSm}>
          <AppText variant="label" color={colors.slate600}>
            Why it matters
          </AppText>
          <AppText color={colors.slate700}>{g.why}</AppText>
        </View>
      ) : null}
      {g.tools.length > 0 ? (
        <View style={styles.gapSm}>
          <AppText variant="label" color={colors.slate600}>
            Tools
          </AppText>
          <View style={styles.tags}>
            {g.tools.map((tool) => (
              <View key={tool} style={styles.tag}>
                <AppText variant="caption" color={colors.slate700}>
                  {tool}
                </AppText>
              </View>
            ))}
          </View>
        </View>
      ) : null}
      {g.references.length > 0 ? (
        <AppText variant="caption" color={colors.slate500}>
          References: {g.references.join(', ')}
        </AppText>
      ) : null}
    </Card>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: colors.paper },
  flex: { flex: 1 },
  missing: { padding: space.xxl },
  hero: { gap: space.sm },
  heroMeta: { flexDirection: 'row', alignItems: 'center', gap: space.sm },
  keyTag: {
    borderWidth: 1,
    borderColor: colors.inkLine,
    backgroundColor: colors.inkDeep,
    borderRadius: radius.sm,
    paddingHorizontal: 7,
    paddingVertical: 2,
  },
  keyText: { fontFamily: fonts.mono, fontSize: 12, lineHeight: 16 },
  body: { padding: space.lg, gap: space.md, paddingBottom: space.xxl * 2 },
  gap: { gap: space.md },
  gapSm: { gap: 4 },
  rowBetween: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' },
  results: { flexDirection: 'row', flexWrap: 'wrap', gap: space.sm },
  resultButton: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 7,
    minHeight: 44,
    paddingHorizontal: 14,
    borderRadius: radius.md,
    borderWidth: 1,
    backgroundColor: colors.white,
  },
  resultDot: { width: 8, height: 8, borderRadius: 4 },
  disabled: { opacity: 0.5 },
  notes: {
    minHeight: 120,
    borderWidth: 1,
    borderColor: colors.slate300,
    borderRadius: radius.md,
    padding: space.md,
    fontFamily: fonts.regular,
    fontSize: 15,
    lineHeight: 22,
    color: colors.ink,
  },
  notesReadOnly: { backgroundColor: colors.slate100 },
  upload: { flexDirection: 'row', alignItems: 'center', gap: space.md },
  uploadDot: { width: 8, height: 8, borderRadius: 4 },
  step: { flexDirection: 'row', gap: space.md, alignItems: 'flex-start' },
  stepNumber: {
    width: 24,
    height: 24,
    borderRadius: 12,
    backgroundColor: colors.mist,
    alignItems: 'center',
    justifyContent: 'center',
    marginTop: 1,
  },
  passBox: {
    backgroundColor: colors.successSoft,
    borderRadius: radius.md,
    padding: space.md,
    gap: 2,
  },
  tags: { flexDirection: 'row', flexWrap: 'wrap', gap: 6 },
  tag: {
    borderRadius: radius.pill,
    backgroundColor: colors.slate100,
    paddingHorizontal: 10,
    paddingVertical: 3,
  },
  pager: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: space.md,
    paddingHorizontal: space.lg,
    paddingTop: space.sm,
    backgroundColor: colors.white,
    borderTopWidth: 1,
    borderTopColor: colors.slate200,
  },
});

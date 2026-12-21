import { useState } from 'react';
import {
  KeyboardAvoidingView,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  TextInput,
  View,
} from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { BrandMark } from '../components/brand-mark';
import { AppText, Banner, Button } from '../components/ui';
import { AuthError } from '../lib/auth';
import { useSession } from '../state/session';
import { colors, fonts, radius, space } from '../theme';

type Step =
  { readonly kind: 'password' } | { readonly kind: 'code'; readonly challengeToken: string };

export default function SignInScreen() {
  const insets = useSafeAreaInsets();
  const { services, completeSignIn, notice } = useSession();
  const [step, setStep] = useState<Step>({ kind: 'password' });
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [useBackupCode, setUseBackupCode] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(task: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await task();
    } catch (err) {
      setError(
        err instanceof AuthError || err instanceof Error
          ? err.message
          : 'Sign-in failed. Please try again.',
      );
    } finally {
      setBusy(false);
    }
  }

  function submitPassword() {
    if (!services) return;
    void run(async () => {
      const outcome = await services.auth.signIn(email, password);
      if (outcome.kind === 'two_factor') {
        setPassword('');
        setStep({ kind: 'code', challengeToken: outcome.challengeToken });
        return;
      }
      setPassword('');
      await completeSignIn(outcome.token);
    });
  }

  function submitCode() {
    if (!services || step.kind !== 'code') return;
    void run(async () => {
      const token = useBackupCode
        ? await services.auth.verifyBackupCode(step.challengeToken, code)
        : await services.auth.verifyTotp(step.challengeToken, code);
      setCode('');
      await completeSignIn(token);
    });
  }

  const canSubmitPassword = email.trim().length > 3 && password.length > 0;
  const canSubmitCode = useBackupCode
    ? code.trim().length >= 8
    : code.replace(/\s+/g, '').length === 6;

  return (
    <KeyboardAvoidingView
      style={styles.root}
      behavior={Platform.OS === 'ios' ? 'padding' : undefined}
    >
      <ScrollView
        contentContainerStyle={[
          styles.scroll,
          { paddingTop: insets.top + 56, paddingBottom: insets.bottom + 24 },
        ]}
        keyboardShouldPersistTaps="handled"
      >
        <View style={styles.brandRow}>
          <BrandMark size={44} />
          <View>
            <AppText variant="title" color={colors.white}>
              AuditDeck
            </AppText>
            <AppText variant="caption" color={colors.slate300}>
              Field audits, on and offline
            </AppText>
          </View>
        </View>

        <View style={styles.card}>
          {step.kind === 'password' ? (
            <>
              <AppText variant="title">Sign in</AppText>
              <AppText color={colors.slate600}>
                Use the account you use for AuditDeck on the web.
              </AppText>
              {notice ? <Banner tone="info">{notice}</Banner> : null}
              <Field label="Email">
                <TextInput
                  value={email}
                  onChangeText={setEmail}
                  autoCapitalize="none"
                  autoComplete="email"
                  autoCorrect={false}
                  keyboardType="email-address"
                  textContentType="username"
                  inputMode="email"
                  returnKeyType="next"
                  style={styles.input}
                  placeholder="you@company.com"
                  placeholderTextColor={colors.slate400}
                  accessibilityLabel="Email"
                />
              </Field>
              <Field label="Password">
                <TextInput
                  value={password}
                  onChangeText={setPassword}
                  secureTextEntry
                  autoComplete="current-password"
                  textContentType="password"
                  returnKeyType="go"
                  onSubmitEditing={canSubmitPassword ? submitPassword : undefined}
                  style={styles.input}
                  accessibilityLabel="Password"
                />
              </Field>
              {error ? <Banner tone="danger">{error}</Banner> : null}
              <Button
                label="Continue"
                onPress={submitPassword}
                disabled={!canSubmitPassword || !services}
                busy={busy}
              />
            </>
          ) : (
            <>
              <AppText variant="title">Two-factor check</AppText>
              <AppText color={colors.slate600}>
                {useBackupCode
                  ? 'Enter one of the backup codes you saved when you set up two-factor authentication.'
                  : 'Enter the 6-digit code from your authenticator app.'}
              </AppText>
              <Field label={useBackupCode ? 'Backup code' : 'Code'}>
                <TextInput
                  value={code}
                  onChangeText={setCode}
                  autoFocus
                  autoCapitalize="none"
                  autoCorrect={false}
                  keyboardType={useBackupCode ? 'default' : 'number-pad'}
                  textContentType="oneTimeCode"
                  autoComplete="one-time-code"
                  maxLength={useBackupCode ? 32 : 7}
                  returnKeyType="go"
                  onSubmitEditing={canSubmitCode ? submitCode : undefined}
                  style={[styles.input, !useBackupCode ? styles.codeInput : null]}
                  accessibilityLabel={useBackupCode ? 'Backup code' : 'Authentication code'}
                />
              </Field>
              {error ? <Banner tone="danger">{error}</Banner> : null}
              <Button
                label="Verify and sign in"
                onPress={submitCode}
                disabled={!canSubmitCode}
                busy={busy}
              />
              <View style={styles.linkRow}>
                <Pressable
                  accessibilityRole="button"
                  onPress={() => {
                    setUseBackupCode((v) => !v);
                    setCode('');
                    setError(null);
                  }}
                  hitSlop={8}
                >
                  <AppText variant="label" color={colors.brand}>
                    {useBackupCode ? 'Use the authenticator code' : 'Use a backup code'}
                  </AppText>
                </Pressable>
                <Pressable
                  accessibilityRole="button"
                  onPress={() => {
                    setStep({ kind: 'password' });
                    setCode('');
                    setError(null);
                  }}
                  hitSlop={8}
                >
                  <AppText variant="label" color={colors.slate600}>
                    Start over
                  </AppText>
                </Pressable>
              </View>
            </>
          )}
        </View>

        <AppText variant="caption" color={colors.slate400} style={styles.footer}>
          Server: {services ? new URL(services.serverUrl).host : 'AuditDeck'}. Your session key is
          kept in the device keychain, never in app storage.
        </AppText>
      </ScrollView>
    </KeyboardAvoidingView>
  );
}

function Field({
  label,
  children,
}: {
  readonly label: string;
  readonly children: React.ReactNode;
}) {
  return (
    <View style={styles.field}>
      <AppText variant="label" color={colors.slate700}>
        {label}
      </AppText>
      {children}
    </View>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: colors.ink },
  scroll: { paddingHorizontal: space.xl, gap: space.xxl, flexGrow: 1 },
  brandRow: { flexDirection: 'row', alignItems: 'center', gap: space.md },
  card: {
    backgroundColor: colors.white,
    borderRadius: 18,
    padding: space.xl,
    gap: space.lg,
  },
  field: { gap: 6 },
  input: {
    minHeight: 48,
    borderWidth: 1,
    borderColor: colors.slate300,
    borderRadius: radius.md,
    paddingHorizontal: space.md,
    fontFamily: fonts.regular,
    fontSize: 16,
    color: colors.ink,
    backgroundColor: colors.white,
  },
  codeInput: { fontFamily: fonts.mono, fontSize: 22, letterSpacing: 6, textAlign: 'center' },
  linkRow: { flexDirection: 'row', justifyContent: 'space-between' },
  footer: { textAlign: 'center' },
});

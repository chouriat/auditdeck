import { AlbertSans_400Regular } from '@expo-google-fonts/albert-sans/400Regular';
import { AlbertSans_500Medium } from '@expo-google-fonts/albert-sans/500Medium';
import { AlbertSans_600SemiBold } from '@expo-google-fonts/albert-sans/600SemiBold';
import { AlbertSans_700Bold } from '@expo-google-fonts/albert-sans/700Bold';
import { IBMPlexMono_500Medium } from '@expo-google-fonts/ibm-plex-mono/500Medium';
import { useFonts } from 'expo-font';
import { Stack } from 'expo-router';
import * as SplashScreen from 'expo-splash-screen';
import { StatusBar } from 'expo-status-bar';
import { useEffect } from 'react';
import { StyleSheet, View } from 'react-native';
import { SafeAreaProvider } from 'react-native-safe-area-context';

import { AppText } from '../components/ui';
import { SessionProvider, useSession } from '../state/session';
import { SyncProvider } from '../state/sync';
import { colors, space } from '../theme';

void SplashScreen.preventAutoHideAsync();

function RootNavigator() {
  const { status, bootError } = useSession();
  const [fontsLoaded] = useFonts({
    AlbertSans_400Regular,
    AlbertSans_500Medium,
    AlbertSans_600SemiBold,
    AlbertSans_700Bold,
    IBMPlexMono_500Medium,
  });
  const ready = fontsLoaded && status !== 'loading';

  useEffect(() => {
    if (ready) {
      void SplashScreen.hideAsync();
    }
  }, [ready]);

  if (!ready) {
    return null;
  }
  if (status === 'error') {
    return (
      <View style={styles.error}>
        <AppText variant="title" color={colors.white}>
          AuditDeck could not start
        </AppText>
        <AppText color={colors.slate300}>{bootError}</AppText>
      </View>
    );
  }

  const signedIn = status === 'signed_in';
  return (
    <Stack
      screenOptions={{
        headerShown: false,
        contentStyle: { backgroundColor: colors.paper },
        animation: 'slide_from_right',
      }}
    >
      <Stack.Protected guard={signedIn}>
        <Stack.Screen name="index" />
        <Stack.Screen name="audits/[auditId]/index" />
        <Stack.Screen name="audits/[auditId]/[itemId]" />
        <Stack.Screen name="account" options={{ presentation: 'modal' }} />
      </Stack.Protected>
      <Stack.Protected guard={!signedIn}>
        <Stack.Screen name="sign-in" options={{ animation: 'fade' }} />
      </Stack.Protected>
    </Stack>
  );
}

export default function RootLayout() {
  return (
    <SafeAreaProvider>
      <StatusBar style="light" />
      <SessionProvider>
        <SyncProvider>
          <RootNavigator />
        </SyncProvider>
      </SessionProvider>
    </SafeAreaProvider>
  );
}

const styles = StyleSheet.create({
  error: {
    flex: 1,
    backgroundColor: colors.ink,
    justifyContent: 'center',
    padding: space.xxl,
    gap: space.md,
  },
});

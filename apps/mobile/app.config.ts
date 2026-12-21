import type { ConfigContext, ExpoConfig } from 'expo/config';

/**
 * AuditDeck mobile (PLAN 9.1–9.4, FR-83).
 *
 * Security settings checked by `tests/security-config.test.ts` against the app's own checklist:
 * - SC-07 (mobile network security): Android cleartext traffic off, no iOS ATS exceptions, the
 *   API URL must be https outside development.
 * - EH-06 (mobile local data storage): the session token and the database key live only in the
 *   Keychain/Keystore (expo-secure-store, this device only, while unlocked); the SQLite cache is
 *   SQLCipher-encrypted; photos wait in the cache folder, which backups skip; Android backups
 *   are off, so nothing can be pulled with `adb backup`.
 */
export default ({ config }: ConfigContext): ExpoConfig => ({
  ...config,
  name: 'AuditDeck',
  slug: 'auditdeck',
  scheme: 'auditdeck',
  version: '0.1.0',
  orientation: 'portrait',
  userInterfaceStyle: 'light',
  icon: './assets/icon.png',
  ios: {
    bundleIdentifier: 'org.auditdeck.mobile',
    supportsTablet: true,
    config: { usesNonExemptEncryption: false },
    infoPlist: {
      // No NSAppTransportSecurity exceptions: system trust store, TLS 1.2+ only (SC-07).
    },
  },
  android: {
    package: 'org.auditdeck.mobile',
    allowBackup: false,
    adaptiveIcon: {
      foregroundImage: './assets/adaptive-icon.png',
      backgroundColor: '#0a2240',
    },
    blockedPermissions: [
      'android.permission.RECORD_AUDIO',
      'android.permission.READ_EXTERNAL_STORAGE',
      'android.permission.WRITE_EXTERNAL_STORAGE',
      'android.permission.SYSTEM_ALERT_WINDOW',
    ],
  },
  web: {
    output: 'single',
  },
  plugins: [
    'expo-router',
    'expo-font',
    // SQLCipher: the audit cache is encrypted at rest with a Keychain/Keystore key (EH-06).
    ['expo-sqlite', { useSQLCipher: true }],
    [
      'expo-splash-screen',
      { backgroundColor: '#0a2240', image: './assets/splash-icon.png', imageWidth: 96 },
    ],
    [
      'expo-secure-store',
      {
        faceIDPermission: false,
        // allowBackup is false, so there is no backup for secure-store to configure.
        configureAndroidBackup: false,
      },
    ],
    [
      'expo-image-picker',
      {
        cameraPermission: 'AuditDeck uses the camera to attach photos to checks as audit evidence.',
        photosPermission: false,
        microphonePermission: false,
      },
    ],
    [
      'expo-build-properties',
      {
        android: { usesCleartextTraffic: false },
      },
    ],
  ],
  experiments: {
    typedRoutes: false,
  },
  extra: {
    apiUrl: process.env.EXPO_PUBLIC_API_URL ?? 'https://auditdeck.org',
  },
});

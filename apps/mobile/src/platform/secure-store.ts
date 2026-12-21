import * as SecureStore from 'expo-secure-store';

import { createTokenVault } from '../lib/token-vault';

/** Keychain (iOS) / Keystore-backed storage (Android), device-only, unlocked-only. */
export const tokenVault = createTokenVault(SecureStore, SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY);

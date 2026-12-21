import { createTokenVault, type SecureKeyValueStore } from '../lib/token-vault';

/**
 * Web preview only (the product targets iOS and Android). The token is kept in memory for the
 * tab's lifetime and never written to localStorage or cookies.
 */
const memory = new Map<string, string>();
const store: SecureKeyValueStore = {
  async getItemAsync(key) {
    return memory.get(key) ?? null;
  },
  async setItemAsync(key, value) {
    memory.set(key, value);
  },
  async deleteItemAsync(key) {
    memory.delete(key);
  },
};

export const tokenVault = createTokenVault(store, null);

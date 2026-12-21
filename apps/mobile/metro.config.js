// Expo's default Metro config already understands pnpm workspaces (SDK 52+).
const { getDefaultConfig } = require('expo/metro-config');

const config = getDefaultConfig(__dirname);

// expo-sqlite's web build (used only by the browser preview) ships a WebAssembly file.
config.resolver.assetExts.push('wasm');

module.exports = config;

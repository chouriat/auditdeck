# Mobile app (`apps/mobile`)

The AuditDeck mobile app is an Expo (SDK 58) app with Expo Router. It lets an auditor sign in,
open an assigned audit, record results and notes item by item, and attach photos from the camera,
including with no network. Everything else (findings, reports, templates, settings) stays on the web.

It talks to the same server as the web app, through `/api/auth/*` (sign-in) and `/api/v1/*`
(everything else), and reuses `@auditdeck/core` (permissions, the FR-37 sync rule) and
`@auditdeck/api-client`.

## Run it

```bash
pnpm install
# Point the app at a server. Production builds accept https only.
EXPO_PUBLIC_API_URL=https://auditdeck.example.com pnpm --filter @auditdeck/mobile start
```

The app uses native modules that Expo Go does not ship with this configuration (SQLCipher through
`expo-sqlite`, `expo-build-properties`), so run it in a **development build**:

```bash
cd apps/mobile
npx expo run:android      # or: npx expo run:ios (macOS with Xcode)
# or build in the cloud with EAS: npx eas build --profile development --platform android
```

Against a local server, development builds also accept `http://localhost:3000`,
`http://127.0.0.1:3000` and the Android emulator's `http://10.0.2.2:3000`. Android release builds
forbid cleartext traffic, so test a release build against an https server.

`pnpm --filter @auditdeck/mobile test` runs the unit tests (local store, sync engine, auth client,
server URL rule, permissions, SC-07/EH-06 configuration checks) on Node, using `node:sqlite` in place
of the device database.

The web target (`npx expo export --platform web`) is a preview only, used for screenshots: it keeps
the session and the queue in memory and cannot take photos. It is not a supported client.

## How sign-in works

The app signs in with email and password, then a TOTP or backup code when the account has 2FA.
It sends `X-AuditDeck-Client: mobile` and never sends or stores cookies:

- The server strips `Set-Cookie` from mobile responses and returns the session token in the JSON body.
- When 2FA is required, the server returns a short-lived `challengeToken`. The app sends it back in
  `X-AuditDeck-Two-Factor-Token` on `/two-factor/verify-totp` or `/two-factor/verify-backup-code`.
  The challenge is single use.
- Every API call then carries `Authorization: Bearer <token>`. Sign-out revokes the session on the server.

Accounts whose organization requires MFA but that have not enrolled yet are told to finish setup on the web.

## Offline work and sync (FR-37)

- Results, notes and photos are written to the device database first, and the screen shows
  "Saved on this device" until the server has them.
- Edits to the same item and field are coalesced: only the latest value is sent.
- On sync, each queued field is sent with the value the device last saw. If the server value moved
  since then, the device value still wins (last write wins per field) and the account screen lists the
  conflict. The activity feed on the web shows both writes.
- Photos upload through a presigned URL, then are confirmed. They are internal-only by default.
- Failures back off from 5 seconds, doubling up to 5 minutes. A permanent refusal (for example the
  audit was completed on the web) parks the edit and shows it on the account screen.
- Sync runs on launch, when the app returns to the foreground, when the network comes back, and every 30 seconds.

## Security checks (SC-07, EH-06)

The app is meant to pass two items of AuditDeck's own web app checklist. The configuration side is
enforced by `apps/mobile/tests/security-config.test.ts`; check the rest on a device before a release.

**SC-07 Mobile network security**

- Android: `usesCleartextTraffic=false` (expo-build-properties). iOS: no ATS exceptions.
- The server URL must be https outside development builds.
- Requests use `credentials: 'omit'`; there is no cookie jar to leak.
- Certificate pinning is not used (see docs/DECISIONS.md).
- On a device: route the phone through an intercepting proxy with its CA **not** trusted and confirm
  sign-in fails; try an `http://` server URL in a release build and confirm it is refused.

**EH-06 Mobile local data storage**

- The session token and the database key live in the Keychain / Keystore (`expo-secure-store`,
  `WHEN_UNLOCKED_THIS_DEVICE_ONLY`), never in the database, files or AsyncStorage.
- The database is encrypted with SQLCipher using a random 256-bit key.
- Photos waiting to upload live in the cache folder (excluded from backups) and are deleted after upload.
- Android backups are off (`allowBackup=false`). Signing out wipes the database and pending photos.
- On iOS, the Keychain survives a reinstall; an install marker in the database makes a fresh install
  discard any leftover token.
- On a device: pull the app sandbox (`adb backup` should be refused; inspect a rooted emulator or an
  unencrypted iOS backup) and confirm no token, email or checklist text is readable in plain files or logs.

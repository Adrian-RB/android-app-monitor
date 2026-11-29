# Android App Monitor

Initial development candidate, v0.0.1. Consent-based Android package inventory and Dropbox reporting. See [approved design](docs/design/V0.0.1_ANDROID_APP_MONITOR.md) and [implementation checkpoint](docs/implementation/V0.0.1_CHECKPOINT.md).

## Setup (after review/build approval)
1. Register a Dropbox scoped developer app. For an existing arbitrary Dropbox folder select Full Dropbox access and enable files.metadata.read, files.content.write and files.content.read (needed to verify existing reports during explicit recovery). A public shared link is not API credentials. Use a private folder for real inventory where possible.
2. Install a consistently signed APK on the consenting device. Android 8.0 or newer.
3. Open Settings, review consent, enter the developer app key (not secret) and the existing folder path in the authorized Dropbox account.
4. Authorize in the external browser; Dropbox's no-redirect authorization-code flow displays a code. Paste it into the app, verify the destination and harmless write test. Enable monitoring.
5. The app creates an Android_<hashed SSAID> subfolder; Latest and Archive report folders are created on sync. Hourly checks and nightly catch-up are best effort under Android background restrictions. Force-stop or uninstall can stop reporting.

No developer key, shared link, token, inventory or signing secret belongs in the repository. Installable test builds require one persistent protected signing key. The manual workflow requires repository secrets MONITOR_KEYSTORE_B64, MONITOR_STORE_PASSWORD, MONITOR_KEY_ALIAS, MONITOR_KEY_PASSWORD and repository variable MONITOR_CERT_SHA256 (certificate SHA-256 hex). It refuses unsigned or differently signed builds. The workflow must be registered on the default branch before manual dispatch; alternatively an authorized local Codex build may use the same signing key and Gradle environment. Do not commit the keystore or secrets. No workflow has been dispatched.

Local compile/test commands after authorization (JDK 17, Gradle 8.9 and Android SDK 35): gradle :app:testDebugUnitTest :app:lintDebug :app:assembleDebug. Debug APKs are not the persistent deployment artifact.

## Recovery
After clearing app data or reinstalling with the same signing key, connect to the original authorized folder, keep monitoring paused, and choose Verify existing Dropbox reports. Only complete committed Latest sets that pass checksum validation can be adopted; restore the complete prior set from the archive if necessary. The archive is never deleted. Missing local head snapshots can be explicitly superseded using retained history; exact lost snapshots cannot be recreated. Resume monitoring after recovery. A 15-minute upload/force-request reconciliation task is a fallback, not an additional periodic inventory scan.

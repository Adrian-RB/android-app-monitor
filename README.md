# Android App Monitor

Initial development candidate, v0.0.1. Consent-based Android package inventory and Dropbox reporting. See [approved design](docs/design/V0.0.1_ANDROID_APP_MONITOR.md) and [implementation checkpoint](docs/implementation/V0.0.1_CHECKPOINT.md).

## Setup (after review/build approval)
1. Register a Dropbox scoped developer app. For an existing arbitrary Dropbox folder select Full Dropbox access and enable files.metadata.read and files.content.write only. A public shared link is not API credentials. Use a private folder for real inventory where possible.
2. Install a consistently signed APK on the consenting device. Android 8.0 or newer.
3. Open Settings, review consent, enter the developer app key (not secret) and the existing folder path in the authorized Dropbox account.
4. Authorize in the external browser; Dropbox's no-redirect authorization-code flow displays a code. Paste it into the app, verify the destination and harmless write test. Enable monitoring.
5. The app creates an Android_<hashed SSAID> subfolder; Latest and Archive report folders are created on sync. Hourly checks and nightly catch-up are best effort under Android background restrictions. Force-stop or uninstall can stop reporting.

No developer key, shared link, token, inventory or signing secret belongs in the repository. Debug signing varies across CI environments; use the same persistent signing key for all installed updates and stable device identification. The manual GitHub Actions workflow is not dispatched by this coding checkpoint. Release signing accepts MONITOR_KEYSTORE, MONITOR_STORE_PASSWORD, MONITOR_KEY_ALIAS and MONITOR_KEY_PASSWORD environment configuration; secure release workflow remains to be approved.

Local build/test commands after authorization (JDK 17, Gradle 8.9 and Android SDK 35): gradle :app:testDebugUnitTest :app:lintDebug :app:assembleDebug.

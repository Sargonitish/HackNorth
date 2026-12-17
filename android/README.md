# Inbox Shield (Android)

Offline-first Android prototype that captures incoming SMS, app notifications, and Gmail emails, scores each message locally with deterministic anti-scam/anti-injection checks, and optionally scans via the TraceGuard `/v1/scan` backend.

## Architecture

- **Capture**: `NotificationListenerService` (`ShieldNotificationListener`), `BroadcastReceiver` (`SmsReceiver` for `SMS_RECEIVED`), and `WorkManager` (`GmailSyncWorker` using Gmail API `gmail.readonly`).
- **Domain**: `MessageNormalizer` -> `Deduplicator` (SHA-256 over `source|sender|body|60s window`) -> `OnDevicePreChecker` -> `ScanMessageUseCase` (opt-in HTTPS `/v1/scan`).
- **Storage & Privacy**: Encrypted Room database (`SQLCipher`) with an AES-256-GCM key in `AndroidKeyStore`. No analytics SDKs, no message bodies in logs, no HTML rendering, and no auto-opening links.

## Setup

### 1. Run the Backend
```powershell
cd ..\backend
.\.venv\Scripts\python -m pip install -r requirements.txt
$env:INBOX_SHIELD_API_KEY="replace-with-strong-key"
.\.venv\Scripts\uvicorn main:app --host 0.0.0.0 --port 8000
```
For device testing, expose the backend over HTTPS (TLS) and configure the URL, `X-API-Key`, and optional SHA-256 SPKI certificate pin in **Settings -> Scanning Mode**.

### 2. Build the Android App
Requirements: JDK 17, Android SDK (API 35), and Gradle 8.9+.
```powershell
cd android
gradle wrapper
.\gradlew assembleDebug
.\gradlew testDebugUnitTest
```
The debug APK is written to `app/build/outputs/apk/debug/app-debug.apk`.

### 3. Sideload the APK
```powershell
adb install -r app/build/outputs/apk/debug/app-debug.apk
```
Or copy `app-debug.apk` to the phone and open it via the system Files app (allow "Install unknown apps" when prompted).

### 4. Granting Permissions
1. **Notification Access**: Tap **Grant Notification Access** in Onboarding (or Android Settings -> Apps -> Special app access -> Notification access -> **Inbox Shield**).
2. **SMS**: Tap **Allow SMS Scanning** when prompted.
3. **Gmail Read-Only**: Configure an Android OAuth 2.0 Client ID for package `com.traceguard.inboxshield` in Google Cloud Console, then tap **Connect Gmail (Read-Only)**.
4. **Battery / OEM Kill**: See **Settings -> Battery / OEM Help** for Samsung, Xiaomi, and Oppo background settings.

The app remains usable with the 30-message synthetic demo feed even if all permissions are denied.

## Known Limits

- **iOS unsupported**: Notification listener and SMS broadcast APIs are Android-only.
- **Google Play Store SMS policy**: Publishing an app with `RECEIVE_SMS` / `READ_SMS` on Google Play requires Google Play's restricted SMS permissions declaration; sideloading or enterprise distribution is unaffected.
- **Synthetic demo data**: The 30 seeded messages are synthetic.

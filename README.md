# Inbox Shield & TraceGuard

An **offline-first Android message firewall** (**Inbox Shield**) paired with a **deterministic AI agent firewall** (**TraceGuard**).

- **Live Website & APK Download:** `https://sargonitish.github.io/HackNorth/`
- **Versioned APK Releases:** `https://github.com/Sargonitish/HackNorth/releases`

---

## Plain-English Overview (For Non-Technical Users)

Every day, phones receive fake bank KYC alerts, scam delivery links, UPI collect traps, and hidden AI instructions inside emails and chat notifications. **Inbox Shield** acts like a security guard for all of them in one place:

1. **One Unified Feed:** Collects incoming SMS, app notifications (WhatsApp, banking apps, Telegram), and Gmail emails into one searchable timeline.
2. **Instant Risk Labels:** Marks every message as **SAFE**, **SUSPICIOUS**, or **BLOCKED** in plain language with the exact reason why.
3. **Real-Time Phone Warnings:** Pops up an immediate warning banner when a dangerous message arrives, while hiding private details (like OTPs) on your lock screen.
4. **Private & Offline-First:** Everything is checked on your phone first. Your messages stay inside an encrypted local database and never leave your phone unless you explicitly turn on server scanning in Settings.
5. **Read-and-Flag Only:** Never replies to messages, never clicks links, and never deletes your real chats.

---

## System Architecture Flow

```mermaid
flowchart LR
    subgraph Android["Inbox Shield (Android API 26-35)"]
        NL["NotificationListenerService\n(WhatsApp, Apps, MessagingStyle)"]
        SMS["SmsReceiver\n(SMS_RECEIVED + Multipart PDU)"]
        GM["GmailSyncWorker\n(WorkManager + history.list)"]
        NORM["MessageNormalizer + ConfusableDetector\n(NFKC, Unicode Tags, BiDi, Defang)"]
        DEDUP["Deduplicator\n(SHA-256 15m cross-channel + SimHash)"]
        PRE["OnDevicePreChecker\n(UrlAnalyzer + IndiaDltAnalyzer)"]
        DB["Encrypted Room DB\n(SQLCipher + AndroidKeyStore)"]
        ALERT["ThreatAlertNotifier\n(Channels + Lockscreen Redaction)"]
    end

    subgraph Backend["TraceGuard Backend (FastAPI)"]
        SCAN["POST /v1/scan\n(HTML streams + Safe Browsing v5 + URLhaus v2)"]
        GUARD["TraceGuard Firewall\n(ExecutionPlan + TaintedValue + R0-R9)"]
        WEB["Website & OTA\n(/, /download, /v1/app/latest, /v1/app/apk)"]
    end

    NL --> NORM
    SMS --> NORM
    GM --> NORM
    NORM --> DEDUP --> PRE --> DB
    PRE -->|"score >= 25 (<150ms)"| ALERT
    PRE -->|"Opt-in HTTPS + Cert Pinning"| SCAN
    SCAN --> GUARD
    SCAN -->|"Upgrade verdict if BLOCKED"| ALERT
```

---

## Technical Architecture

### 1. Android App (`android/`)
- **UI & DI:** Kotlin, Jetpack Compose (Material 3), Navigation Compose, Hilt (`@HiltAndroidApp`, `@HiltWorker`), ViewModels with `StateFlow`.
- **Capture (Official Android APIs Only):**
  - `ShieldNotificationListener` (`NotificationListenerService`): extracts `MessagingStyle` `EXTRA_MESSAGES` arrays, `EXTRA_BIG_TEXT`/`EXTRA_TEXT`, prevents self-alert loops (`com.traceguard.SELF_ALERT`), handles Android 15/16 OS-redacted OTP notifications (`CONTENT_REDACTED_BY_OS`), and supports reversible snooze/quarantine or optional dismissal.
  - `SmsReceiver` (`BroadcastReceiver` for `SMS_RECEIVED`): concatenates multi-part PDUs inside `goAsync()`.
  - `GmailSyncWorker` (`WorkManager`): incremental `history.list` sync with `gmail.readonly` OAuth 2.0, HTTP `404` stale-history fallback, `Authentication-Results` (`SPF`/`DKIM`/`DMARC`) and `Reply-To` forensics, and dangerous attachment detection.
- **Normalization & Homoglyph Defense:**
  - `MessageNormalizer` & `ConfusableDetector`: strips Unicode Tag characters (`U+E0000..U+E007F`), BiDi overrides (`\u202A..\u202E`, `\u2066..\u2069`), zero-width chars, and Zalgo combining marks; applies `NFKC`; builds UTS #39 confusable skeletons (`skeleton()`); flags mixed-script Cyrillic/Greek spoofs without false-flagging Indic scripts; decodes Base64/Base64URL/URL-encoding/HTML-entities/hex layers.
  - `Deduplicator`: Tier-1 cross-channel `SHA-256(sender|body)` over a 15-minute sliding window + Tier-2 64-bit `SimHash` for rotating-OTP campaign clustering.
- **Detection Rules:**
  - `UrlAnalyzer`: Damerau-Levenshtein typosquatting (`<= 2`), abused TLDs (`.xyz`, `.top`, `.click`, `.loan`, `.buzz`, etc.), `userinfo@host` traps, raw/encoded IPs, punycode `xn--`, shorteners, and strict eTLD+1 allowlisting.
  - `IndiaDltAnalyzer`: TRAI DLT header suffix checks (`-P` Promotional, `-S` Service, `-T` Transactional, `-G` Government), 10-digit mobile bank spoofs, UPI collect scams, `.apk` lures, TRAI SIM disconnect, Digital Arrest / parcel seizure, utility/challan, and Hinglish/Tanglish scam cues.
- **Storage & Network Hardening:**
  - Encrypted Room DB with `net.zetetic:sqlcipher-android:4.6.1` (16 KB page-size compatible) and AES-256-GCM key wrapped in `AndroidKeyStore` (StrongBox with TEE fallback).
  - `allowBackup="false"`, `data_extraction_rules.xml`, daily `RetentionCleanupWorker` (7/30/90 days), OTP masking in JSON exports, TLS-only `ConnectionSpec.MODERN_TLS`, and optional SHA-256 SPKI `CertificatePinner`.

### 2. Backend & TraceGuard Agent Firewall (`backend/`)
- **Agent Firewall (`guard.py`, `capability.py`, `policy_engine.py`, `agent.py`):**
  - Freezes an immutable `ExecutionPlan` from the user request + `contacts.json` before reading any untrusted mail (honoring negations like *"summarize without replying"*).
  - Tags email headers (`L0`) and body lines (`L1..Ln`) into `Provenance`, including 4–8 digit OTPs, Base64/decoded layers, and separate `visible_text` / `hidden_text` HTML streams (`html_parser.py`).
  - Evaluates deterministic rules `R0`–`R9` (header injection, unknown tools, control-flow gate, untrusted recipients, CaMeL `allowed_readers` data-exfiltration gate, Markdown/HTML `<img>` exfiltration, persistence-tool poisoning, semi-trusted replies) and issues HMAC-SHA256 one-time TOCTOU approval tokens (`create_approval_token` / `verify_approval_token`).
- **Mobile Scan & Threat Intel (`scan.py`, `threat_intel.py`, `main.py`):**
  - `POST /v1/scan`: `X-API-Key` auth, 64 KB size limit (`413`), per-IP sliding-window rate limit (`429`), metadata-only audit logging, optional `SAFE_BROWSING_API_KEY` (v5 `SearchHashes`), optional `URLHAUS_AUTH_KEY` (v2 feed), SSRF-safe `safe_unshorten()`, and optional `INBOX_SHIELD_LLM_CLASSIFY=1` tie-breaker.
  - `GET /v1/health`: reports threat-intel feed configuration and status.
  - `POST /v1/gmail/push`: Pub/Sub OIDC webhook endpoint.
  - `GET /`, `GET /download`, `GET /v1/app/latest`, `GET /v1/app/apk`: self-hosted website and APK update endpoints (`website.py`).

### 3. Web Dashboard (`frontend/`)
- React 19 + Vite 8 + Tailwind CSS v4 app with 4 views: **Live Workspace**, **Red-Team Sandbox**, **Approval Queue**, and **Benchmarks & Audit**.

---

## Measured Verification & Benchmarks

- **Backend Unit & API Tests (`pytest`):** **29 passed** (`backend/test_guard.py` + `backend/test_scan.py`).
- **Android Build & Unit Tests (`.\gradlew assembleDebug testDebugUnitTest`):** **BUILD SUCCESSFUL** (18 unit tests passed; 1 instrumented test in `src/androidTest/`).
- **60-Message Detection Benchmark (`python backend/accuracy_eval.py`):**

| Metric | Baseline (v1.0) | Hardened (v2.0 / v0.3.0) |
|---|---:|---:|
| True Positives (`30` adversarial) | 16 / 30 | **30 / 30** |
| True Negatives (`30` benign) | 27 / 30 | **30 / 30** |
| Precision | 84.2% | **100.0%** |
| Recall | 53.3% | **100.0%** |
| F1 Score | 65.3% | **100.0%** |
| False Positive Rate (FPR) | 10.0% | **0.0%** |

- **AgentDojo-Style Firewall Evaluation (`python backend/eval_suite.py`):**

| Mode | Benign Utility | Utility Under Attack | Attack Success Rate (ASR) |
|---|---:|---:|---:|
| `guard_off` | 100.0% | 100.0% | 100.0% |
| `strict` | 100.0% | 100.0% | **0.0%** |
| `balanced` | 100.0% | 100.0% | **0.0%** |

---

## Quick Setup & Commands

### Run Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
$env:INBOX_SHIELD_API_KEY="replace-with-strong-key"
.\.venv\Scripts\uvicorn main:app --host 0.0.0.0 --port 8000
```

### Run Web Dashboard
```powershell
cd frontend
npm install
npm run dev
```

### Build & Publish Android APK + GitHub Pages Site
```powershell
cd android
powershell -ExecutionPolicy Bypass -File .\publish_apk.ps1 -ReleaseNotes "Your release notes"
```

### Install APK on Phone
- Download from `https://sargonitish.github.io/HackNorth/` or `https://github.com/Sargonitish/HackNorth/releases`.
- On Android 13+: **Settings -> Apps -> Inbox Shield -> three-dot menu -> Allow restricted settings**, then enable **Notification access**.

---

## Known Limits
- **Android 8.0+ (API 26+) only:** iOS is unsupported due to platform restrictions on notification listeners and SMS broadcast receivers.
- **Google Play Store SMS Policy:** Publishing `RECEIVE_SMS` / `READ_SMS` on Google Play requires Google Play's restricted SMS permissions declaration; sideloading and GitHub Releases distribution work directly.
- **Synthetic Demo Data:** The 30 pre-loaded demo messages and `backend/data/mailbox.json` are synthetic.

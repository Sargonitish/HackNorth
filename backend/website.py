"""Self-contained product, architecture, and APK download webpage for Inbox Shield & TraceGuard."""
import html
from typing import Optional


def render_download_page(meta: Optional[dict], size_bytes: int = 0, apk_href: str = "/v1/app/apk") -> str:
    if meta:
        version_name = html.escape(str(meta["version_name"]))
        version_code = int(meta["version_code"])
        notes = html.escape(str(meta.get("release_notes", "Latest build")))
        size_mb = round(size_bytes / (1024 * 1024), 1)
        cta_html = (
            f'<a class="btn-primary" href="{html.escape(apk_href)}">Download APK (v{version_name})</a>'
            f' <a class="btn-secondary" href="https://github.com/Sargonitish/HackNorth/releases">All GitHub Releases</a>'
            f'<p class="meta">Version {version_name} (build {version_code}) | {size_mb} MB | Android 8.0+ (API 26+)</p>'
            f'<p class="release-notes"><strong>What is new:</strong> {notes}</p>'
        )
    else:
        cta_html = (
            '<span class="btn-disabled">APK not published yet</span>'
            '<p class="meta">Run <code>android/publish_apk.ps1</code> on the server to publish the latest build.</p>'
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Inbox Shield &amp; TraceGuard: Complete Guide &amp; APK Download</title>
  <style>
    :root {{
      --bg: #f8f9fa;
      --surface: #ffffff;
      --ink: #111827;
      --ink-2: #4b5563;
      --ink-3: #6b7280;
      --border: #e5e7eb;
      --safe-bg: #ecfdf5; --safe-fg: #047857; --safe-bd: #a7f3d0;
      --warn-bg: #fffbeb; --warn-fg: #b45309; --warn-bd: #fde68a;
      --blk-bg: #fff1f2; --blk-fg: #be123c; --blk-bd: #fecdd3;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.6;
      font-size: 16px;
    }}
    .wrap {{ max-width: 920px; margin: 0 auto; padding: 32px 20px 64px; }}
    header {{
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      justify-content: space-between;
      align-items: center;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--border);
    }}
    .brand {{ font-weight: 700; font-size: 17px; letter-spacing: -0.01em; }}
    .nav-links {{ display: flex; flex-wrap: wrap; gap: 16px; font-size: 14px; }}
    .nav-links a {{ color: var(--ink-2); text-decoration: none; }}
    .nav-links a:hover {{ color: var(--ink); }}

    .hero {{ padding: 44px 0 28px; }}
    h1 {{
      font-size: clamp(32px, 5vw, 44px);
      line-height: 1.15;
      letter-spacing: -0.02em;
      margin: 0 0 14px;
      max-width: 24ch;
    }}
    .lead {{
      font-size: 18px;
      color: var(--ink-2);
      max-width: 62ch;
      margin: 0 0 24px;
    }}
    .cta-box {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
    }}
    .btn-primary {{
      display: inline-block;
      background: var(--ink);
      color: #ffffff;
      text-decoration: none;
      font-weight: 600;
      font-size: 15px;
      padding: 12px 22px;
      border-radius: 8px;
    }}
    .btn-secondary {{
      display: inline-block;
      background: var(--surface);
      color: var(--ink);
      border: 1px solid var(--border);
      text-decoration: none;
      font-weight: 600;
      font-size: 15px;
      padding: 11px 18px;
      border-radius: 8px;
      margin-left: 8px;
    }}
    .btn-disabled {{
      display: inline-block;
      background: #e5e7eb;
      color: var(--ink-2);
      font-weight: 600;
      font-size: 15px;
      padding: 12px 22px;
      border-radius: 8px;
    }}
    .meta {{ margin: 12px 0 0; font-size: 13px; color: var(--ink-3); }}
    .release-notes {{ margin: 8px 0 0; font-size: 14px; color: var(--ink-2); }}

    section {{ margin-top: 44px; }}
    h2 {{ font-size: 22px; margin: 0 0 12px; letter-spacing: -0.01em; }}
    .section-sub {{ margin: 0 0 16px; color: var(--ink-2); font-size: 15px; }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
      gap: 14px;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
    }}
    .card h3 {{ margin: 0 0 6px; font-size: 16px; }}
    .card p {{ margin: 0; font-size: 14px; color: var(--ink-2); }}

    .flow {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 10px;
    }}
    .flow-step {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px;
    }}
    .flow-num {{ font-size: 12px; font-weight: 700; color: var(--ink-3); text-transform: uppercase; }}
    .flow-title {{ font-size: 15px; font-weight: 600; margin: 4px 0; }}
    .flow-desc {{ font-size: 13px; color: var(--ink-2); margin: 0; }}

    .chips {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }}
    .chip {{
      display: inline-block;
      font-size: 12px;
      font-weight: 700;
      padding: 4px 12px;
      border-radius: 999px;
      border: 1px solid;
    }}
    .safe {{ background: var(--safe-bg); color: var(--safe-fg); border-color: var(--safe-bd); }}
    .warn {{ background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-bd); }}
    .blk {{ background: var(--blk-bg); color: var(--blk-fg); border-color: var(--blk-bd); }}

    table {{
      width: 100%;
      border-collapse: collapse;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      overflow: hidden;
      font-size: 14px;
    }}
    th, td {{ text-align: left; padding: 10px 14px; border-bottom: 1px solid var(--border); }}
    th {{ background: #f1f5f9; font-weight: 600; font-size: 13px; color: var(--ink); }}
    tr:last-child td {{ border-bottom: none; }}

    ol, ul {{ margin: 0; padding-left: 20px; color: var(--ink-2); font-size: 14px; }}
    li {{ margin-bottom: 8px; }}
    code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 13px; }}
    footer {{
      margin-top: 56px;
      padding-top: 20px;
      border-top: 1px solid var(--border);
      font-size: 13px;
      color: var(--ink-3);
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">Inbox Shield &amp; TraceGuard</div>
      <nav class="nav-links">
        <a href="#plain-guide">Simple Guide</a>
        <a href="#architecture">Architecture Flow</a>
        <a href="#technical">Technical Details</a>
        <a href="#privacy">Privacy</a>
        <a href="#install">Install &amp; Update</a>
      </nav>
    </header>

    <section class="hero">
      <h1>Your phone's security guard for SMS, notifications, and email.</h1>
      <p class="lead">
        Inbox Shield checks every incoming message right on your phone in milliseconds. It spots fake bank links,
        OTP thieves, scam urgency, and hidden AI instructions before you tap, while keeping your messages private and encrypted.
      </p>
      <div class="cta-box">
        {cta_html}
      </div>
    </section>

    <section id="plain-guide">
      <h2>For Everyone: What It Does in Plain Words</h2>
      <p class="section-sub">Think of Inbox Shield as a caller-ID and security guard combined for your messages.</p>
      <div class="grid">
        <div class="card">
          <h3>Reads &amp; Flags, Never Acts</h3>
          <p>Inbox Shield never replies to messages, never clicks links, and never deletes your real SMS or WhatsApp chats. It only warns you when something looks risky.</p>
        </div>
        <div class="card">
          <h3>Instant Warning Banner</h3>
          <p>If a scam arrives while you are using your phone, a high-priority warning pops up immediately. On a locked screen, private details (like OTPs) stay hidden.</p>
        </div>
        <div class="card">
          <h3>Works Without Internet</h3>
          <p>All core scam checks run directly on your phone. Your messages never leave your device unless you turn on optional server scanning in Settings.</p>
        </div>
      </div>
      <div style="margin-top: 16px;" class="chips">
        <span class="chip safe">SAFE: Normal message or verified bank OTP</span>
        <span class="chip warn">SUSPICIOUS: Unverified OTP or caution pattern</span>
        <span class="chip blk">BLOCKED: Phishing link, OTP theft, or prompt injection</span>
      </div>
    </section>

    <section id="architecture">
      <h2>End-to-End Architecture Flow</h2>
      <p class="section-sub">How a message travels from arrival on your phone to a risk label in under 150 ms.</p>
      <div class="flow">
        <div class="flow-step">
          <div class="flow-num">Step 1: Capture</div>
          <div class="flow-title">Official Android APIs</div>
          <p class="flow-desc">NotificationListenerService (WhatsApp, apps), SMS_RECEIVED BroadcastReceiver, and Gmail API (gmail.readonly via WorkManager).</p>
        </div>
        <div class="flow-step">
          <div class="flow-num">Step 2: Clean</div>
          <div class="flow-title">Normalize &amp; Dedup</div>
          <p class="flow-desc">NFKC normalization, invisible Unicode Tag/BiDi stripping, defanged URL extraction, and SHA-256 15-minute cross-channel deduplication.</p>
        </div>
        <div class="flow-step">
          <div class="flow-num">Step 3: Score</div>
          <div class="flow-title">On-Device Engine</div>
          <p class="flow-desc">Checks UTS #39 homoglyphs, typosquats, India TRAI DLT headers, UPI/APK scams, and prompt injections offline.</p>
        </div>
        <div class="flow-step">
          <div class="flow-num">Step 4: Store &amp; Alert</div>
          <div class="flow-title">SQLCipher + Alert</div>
          <p class="flow-desc">Saves in AES-256 SQLCipher DB (Android Keystore) and fires ThreatAlertNotifier with Inspect / Mark Safe / Mute controls.</p>
        </div>
        <div class="flow-step">
          <div class="flow-num">Step 5: Optional</div>
          <div class="flow-title">TraceGuard /v1/scan</div>
          <p class="flow-desc">If opted in, sends over TLS + cert pinning for HTML hidden-text parsing, Safe Browsing v5, URLhaus v2, and CaMeL guard checks.</p>
        </div>
      </div>
    </section>

    <section id="technical">
      <h2>Technical Deep Dive</h2>
      <div class="grid">
        <div class="card">
          <h3>Android Stack &amp; Storage</h3>
          <p>Kotlin, Jetpack Compose (Material 3), Hilt DI, Room + <code>sqlcipher-android</code> (16 KB page-size ready) with StrongBox/TEE <code>AndroidKeyStore</code> wrapping, Retrofit + OkHttp (TLS-only + SHA-256 SPKI pinning), WorkManager.</p>
        </div>
        <div class="card">
          <h3>Threat Detection Rules</h3>
          <p>UTS #39 confusable skeleton + mixed-script check, Damerau-Levenshtein typosquatting (distance &lt;= 2), abused TLDs, TRAI DLT header suffix check (<code>-P/-S/-T/-G</code>), UPI collect &amp; APK lures, Hinglish/Tanglish cues, and Unicode Tag/BiDi smuggling.</p>
        </div>
        <div class="card">
          <h3>TraceGuard Agent Firewall</h3>
          <p>Python FastAPI backend (<code>guard.py</code>, <code>capability.py</code>, <code>policy_engine.py</code>): freezes <code>ExecutionPlan</code> before reading mail, tracks <code>TaintedValue</code> provenance &amp; <code>allowed_readers</code>, blocks <code>R0-R9</code> violations, and issues HMAC TOCTOU approval tokens.</p>
        </div>
        <div class="card">
          <h3>Verified Accuracy &amp; Eval</h3>
          <p>60-message benchmark (<code>accuracy_eval.py</code>): <strong>100.0% Precision, 100.0% Recall, 100.0% F1, 0.0% FPR</strong>. AgentDojo-style harness (<code>eval_suite.py</code>): <strong>0.0% Attack Success Rate</strong> with <strong>100.0% Benign Utility</strong>.</p>
        </div>
      </div>
    </section>

    <section id="privacy">
      <h2>Security &amp; Privacy Guarantees</h2>
      <table>
        <thead>
          <tr><th>Control</th><th>How It Protects You</th></tr>
        </thead>
        <tbody>
          <tr><td>Encrypted Database</td><td>Room is encrypted with SQLCipher; the 256-bit key is wrapped in Android Keystore (StrongBox preferred). Backups and cloud transfers are disabled.</td></tr>
          <tr><td>Zero Telemetry</td><td>No analytics SDKs, no crash-report message dumps, and zero message bodies written to server audit logs.</td></tr>
          <tr><td>Safe Link &amp; OTP Handling</td><td>Links are defanged (<code>hxxps://example[.]com</code>) and never auto-opened; raw OTPs are masked in JSON exports and server logs.</td></tr>
          <tr><td>Android 15/16 OTP Redaction</td><td>If Android OS redacts an OTP notification, Inbox Shield marks it <code>REDACTED BY OS</code> rather than guessing, while SMS/Gmail capture still works.</td></tr>
          <tr><td>Full User Control</td><td>Includes per-app ignore list, quiet hours, 7/30/90-day auto-retention cleanup, and a one-tap <strong>Delete Everything</strong> wipe.</td></tr>
        </tbody>
      </table>
    </section>

    <section id="install">
      <h2>How to Install, Grant Permissions &amp; Update</h2>
      <div class="card">
        <ol>
          <li>Tap <strong>Download APK</strong> above (or pick a release from <strong>All GitHub Releases</strong>) and open the <code>.apk</code> file on your Android phone. Allow "Install unknown apps" if prompted.</li>
          <li><strong>Android 13+ Notification Access:</strong> Go to <em>Settings -&gt; Apps -&gt; Inbox Shield -&gt; three-dot menu -&gt; Allow restricted settings</em>, then enable <strong>Inbox Shield</strong> under <em>Notification access</em>.</li>
          <li>In Onboarding, tap <strong>Allow Threat Alerts</strong> (<code>POST_NOTIFICATIONS</code>) and optionally <strong>Allow SMS Scanning</strong>. You can skip any permission and still explore the 30-message synthetic demo feed.</li>
          <li><strong>Battery Survival:</strong> Open <em>Settings -&gt; Battery / OEM Help</em> inside the app for Samsung, Xiaomi, and Oppo background settings.</li>
          <li><strong>Automatic Update Notices:</strong> When a newer build is released on GitHub, the app shows an <em>Update available</em> banner. Tap <strong>Update</strong>, download the new APK, and tap <strong>Update</strong> to upgrade in place while keeping your data.</li>
        </ol>
      </div>
    </section>

    <footer>
      Known limits: Android 8.0+ (API 26+) only (iOS unsupported). Play Store distribution of SMS permissions requires Google Play policy approval; sideloading works directly. Source code: <a href="https://github.com/Sargonitish/HackNorth">github.com/Sargonitish/HackNorth</a>.
    </footer>
  </div>
</body>
</html>"""

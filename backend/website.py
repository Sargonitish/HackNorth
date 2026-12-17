"""Self-contained product and APK download webpage for Inbox Shield."""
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
            f'<p class="release-notes"><strong>Release notes:</strong> {notes}</p>'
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
  <title>Inbox Shield: Offline-First Android Message Firewall</title>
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
      line-height: 1.55;
      font-size: 16px;
    }}
    .wrap {{ max-width: 880px; margin: 0 auto; padding: 32px 20px 64px; }}
    header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding-bottom: 24px;
      border-bottom: 1px solid var(--border);
    }}
    .brand {{ font-weight: 700; font-size: 16px; letter-spacing: -0.01em; }}
    .nav-links {{ display: flex; gap: 16px; font-size: 14px; }}
    .nav-links a {{ color: var(--ink-2); text-decoration: none; }}
    .nav-links a:hover {{ color: var(--ink); }}

    .hero {{ padding: 48px 0 36px; }}
    h1 {{
      font-size: clamp(32px, 5vw, 44px);
      line-height: 1.15;
      letter-spacing: -0.02em;
      margin: 0 0 14px;
      max-width: 22ch;
    }}
    .lead {{
      font-size: 18px;
      color: var(--ink-2);
      max-width: 58ch;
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
    .meta {{ margin: 10px 0 0; font-size: 13px; color: var(--ink-3); }}
    .release-notes {{ margin: 10px 0 0; font-size: 14px; color: var(--ink-2); }}

    section {{ margin-top: 44px; }}
    h2 {{ font-size: 20px; margin: 0 0 14px; letter-spacing: -0.01em; }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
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
      <div class="brand">Inbox Shield</div>
      <nav class="nav-links">
        <a href="#how-it-works">How it works</a>
        <a href="#privacy">Privacy</a>
        <a href="#install">Install guide</a>
      </nav>
    </header>

    <section class="hero">
      <h1>Every SMS, notification, and email scored on your phone.</h1>
      <p class="lead">
        Inbox Shield is an offline-first Android firewall that catches phishing links, OTP theft,
        scam urgency, and prompt-injection attacks before you tap.
      </p>
      <div class="cta-box">
        {cta_html}
      </div>
    </section>

    <section id="how-it-works">
      <h2>How Inbox Shield Works</h2>
      <div class="grid">
        <div class="card">
          <h3>1. Official Capture</h3>
          <p>Listens using official Android APIs only: NotificationListenerService for apps (WhatsApp, banking), SMS_RECEIVED for SMS, and read-only Gmail OAuth via WorkManager. No screen scraping or accessibility services.</p>
        </div>
        <div class="card">
          <h3>2. Normalize &amp; Deduplicate</h3>
          <p>Strips hidden control and zero-width characters, applies NFKC normalization, extracts URLs as plain text, and deduplicates repeats using a SHA-256 hash over a 60-second window.</p>
        </div>
        <div class="card">
          <h3>3. On-Device Pre-Check</h3>
          <p>Scores messages locally without internet for OTP theft requests, shortened URLs (bit.ly, tinyurl), look-alike or raw IP domains, KYC/suspension urgency, and prompt injections.</p>
        </div>
        <div class="card">
          <h3>4. Optional Server Scan</h3>
          <p>Raw content stays on your phone by default. Only if you enable "Scan with server (HTTPS)" in Settings does the app consult the TraceGuard /v1/scan backend.</p>
        </div>
      </div>
    </section>

    <section>
      <h2>Risk Labels &amp; App Screens</h2>
      <div class="chips">
        <span class="chip safe">SAFE: No risk indicators found</span>
        <span class="chip warn">SUSPICIOUS: OTP or caution pattern</span>
        <span class="chip blk">BLOCKED: High-risk phishing, OTP theft, or injection</span>
      </div>
      <div class="grid">
        <div class="card">
          <h3>Unified Feed &amp; Detail</h3>
          <p>Day-grouped feed with filters (All, SMS, Email, Notifications, Flagged), search, swipe-to-archive, and read-only link inspection with Mark safe, Report, and Delete.</p>
        </div>
        <div class="card">
          <h3>Dashboard &amp; Rules</h3>
          <p>Verdict counts, 7-day volume chart, top risky senders, per-app ignore list, quiet hours, 7/30/90-day retention, JSON export, and one-tap Delete Everything.</p>
        </div>
      </div>
    </section>

    <section id="privacy">
      <h2>Security &amp; Privacy Guarantees</h2>
      <div class="card">
        <ul>
          <li><strong>Encrypted local storage:</strong> Room database is encrypted with SQLCipher using an AES-256-GCM key stored in Android Keystore.</li>
          <li><strong>No telemetry or body logging:</strong> Zero analytics SDKs; message bodies are never written to logs or crash reports.</li>
          <li><strong>TLS and certificate pinning:</strong> Cleartext HTTP is disabled; server scans require HTTPS with optional SHA-256 SPKI pinning.</li>
          <li><strong>Read-and-flag only:</strong> Never renders HTML, never auto-opens links, and never auto-replies to messages.</li>
        </ul>
      </div>
    </section>

    <section id="install">
      <h2>How to Install &amp; Update</h2>
      <div class="card">
        <ol>
          <li>Tap <strong>Download APK</strong> above and open the downloaded <code>.apk</code> file on your Android phone. Allow "Install unknown apps" if prompted.</li>
          <li><strong>Android 13+ Notification Access:</strong> Go to <em>Settings -&gt; Apps -&gt; Inbox Shield -&gt; three-dot menu -&gt; Allow restricted settings</em>, then enable <strong>Inbox Shield</strong> under <em>Notification access</em>.</li>
          <li>Grant SMS permission in Onboarding if you want live SMS scanning (the app still opens with 30 synthetic demo messages if you skip permissions).</li>
          <li><strong>Updating later:</strong> When a newer build is published here, the app shows an <em>Update available</em> banner. Tap <strong>Update</strong>, download the new APK, and tap <strong>Update</strong> in the installer to upgrade in place while keeping your data.</li>
        </ol>
      </div>
    </section>

    <footer>
      Known limits: Android 8.0+ (API 26+) only (iOS unsupported). Play Store distribution of SMS permissions requires Google Play policy approval; sideloading works directly.
    </footer>
  </div>
</body>
</html>"""

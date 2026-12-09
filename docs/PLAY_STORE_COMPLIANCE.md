# ButterBuster — Google Play Console Compliance (`VpnService` & Data Safety)

Submission-ready answers for Google Play Console App Content, `VpnService` Policy Declaration, and Data Safety.

---

## 1. `VpnService` Policy Declaration

- **Core Functionality:** Privacy Browser (`ButterBuster`) using an on-device local `VpnService` tunnel to route browser traffic through its fail-closed Rust privacy engine (`butterbuster-core`) and block IPv6/DNS leaks.
- **App Scoping:** By default, `ButterBusterVpnService` calls `builder.addAllowedApplication(packageName)` so only ButterBuster's own traffic enters the local TUN.
- **No Ad Fraud / No Traffic Monetization:** ButterBuster never manipulates third-party ads, never sells bandwidth, and never logs user traffic.

### Mandatory Demo Video Checklist (Unlisted YouTube / MP4, <= 60s)
1. Launch ButterBuster cleanly from the Android home screen.
2. Show the in-app disclosure/onboarding explaining local `VpnService` privacy & IPv6/DNS protection.
3. Show the system Android VPN consent dialog (`VpnService.prepare()`) and tap **OK**.
4. Show the Android VPN key icon in the status bar and the persistent foreground notification with **Pause** and **Shred & Disconnect** actions.
5. Load a webpage in GeckoView and tap **Shred & Disconnect** to demonstrate immediate tunnel teardown.

---

## 2. Data Safety Form Answers

| Question | Answer | Notes |
|---|---|---|
| Does your app collect or share any required user data types? | **Yes (Pro Billing / Account Sync only)** | Free tier collects/shares **zero** data. |
| Is all collected data encrypted in transit? | **Yes** | HTTPS/TLS 1.2+ (`rustls`). |
| Do you provide a way for users to request data deletion? | **Yes** | In-app **Shred** wipes local RAM state; anonymous Pro accounts hold no email/PII (`web/support/`). |
| **Purchase history** (Pro subscribers) | **Collected (via Google Play Billing)** | Purpose: App functionality (Pro entitlement). Not shared with third parties. |
| **App info / Account IDs** (Pro subscribers) | **Collected (16-digit anonymous code SHA-256 hash + up to 5 device public keys)** | Purpose: App functionality (5-device Pro sync). Zero emails, zero IP logs. |
| **Location, Contacts, Photos, Audio, Web Browsing, Crash Logs, Advertising ID** | **No — Not collected, not shared** | History/cookies/cache stay in RAM only and purge on tab/app close. |

---

## 3. App Content & Rollout Plan
- **Ads:** No, my app does not contain ads.
- **Target Audience:** 13+ (or 18+ depending on region).
- **Special Access:** `FOREGROUND_SERVICE_SPECIAL_USE` (`privacy_browser_local_vpn_tunnel`).
- **Rollout:**
  1. Upload signed `app-release.aab` to **Internal Testing** and verify crash-free startup + `ipleak.net`.
  2. Promote to **Closed Testing** (12+ testers / 14 days if required for personal developer accounts).
  3. Submit for **Production** review with Privacy Policy URL `https://butterbuster.net/privacy/`.

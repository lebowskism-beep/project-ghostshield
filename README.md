# PROJECT GHOSTSHIELD — Android tracker/ad blocker

GhostShield does one thing: **block known tracker, advertising,
social-tracking and phone-telemetry domains on your phone**, so social
apps (Meta/Facebook/Instagram, TikTok/ByteDance, Snap, X…), ad
networks, analytics/fingerprinting companies, and phone-maker
telemetry endpoints can't phone home as easily.

It was slimmed down from a broader privacy-audit app on Andrew's
direction ("orient GhostShield to mostly blocking trackers and ads…
remove most of that other stuff"). The spyware scanner, guided
audits, threat-intel center, hardening/recommendation catalogs, EXIF
tool, password checker, tracker-SDK inventory and spam-call blocking
were **deleted**, not hidden.

> **Honest scope:** GhostShield blocks *known tracking endpoints* at
> DNS level. It cannot stop what an app collects inside itself and
> sends to its own servers (e.g. the Facebook app talking to
> facebook.com graph endpoints), see inside encrypted first-party
> traffic, or block ads served from the same domain as the content
> (e.g. YouTube ads). "Blocks known Meta tracking endpoints" is the
> claim — never "stops Facebook spying."

"> **v0.2.4 — live counters.** Home stats now refresh in place every
> ~2 seconds while you watch (field bug: blocking worked but the
> number looked frozen), and a `[QUERIES]` counter shows DNS queries
> seen today (allowed + blocked) — if it stays 0 while you browse,
> DNS is bypassing the filter (Private DNS / in-app encrypted DNS).
>
> **v0.2.3 — hacker-terminal re-skin.** Terminal green on near-black,
> monospace type, scanline/ghost-shield iconography, `[OK]`/`[BLOCKED]`
> status tags and a brief skippable boot sequence. Cosmetic only: same
> calm layout, plain language, contrast-safe bright body text, no new
> permissions or behavior changes.

## How it works

- **Local VPN, DNS only.** Android routes DNS queries to two virtual
  addresses (`10.0.0.2`, `fd00::2`) that exist only inside the app.
  Only those routes enter the TUN interface — **no other traffic is
  captured, inspected, or sent anywhere**. There is no GhostShield
  server.
- Each query is checked on-device against the blocklists. Blocked
  names get an immediate **NXDOMAIN** answer (cleaner than a
  `0.0.0.0` sinkhole: apps fail fast, A and AAAA behave the same).
  Allowed queries are forwarded to the upstream resolver *you* pick
  (system default, Cloudflare 1.1.1.1, Quad9 9.9.9.9, or Google
  8.8.8.8) over a `protect()`-ed, connected socket (so spoofed
  responses from other sources are dropped by the kernel, and the
  transaction id + question name are verified before relaying). If
  you picked the system default and it cannot be read, GhostShield
  falls back to 1.1.1.1 **and says so on the Home status line** —
  never silently.
  **The upstream resolver sees your allowed queries — that is how DNS
  works.** Blocked queries never leave the phone.
- **Fail-open:** if the filter ever dies, the VPN tears itself down
  so DNS returns to normal instead of being blackholed, and the app
  says so loudly. It must never silently break your connectivity.
- A persistent notification shows "GhostShield is blocking trackers
  — N blocked today" with **Turn off** and **Allow last blocked**
  actions (panic/off and quick-allowlist without opening the app).
  If another VPN takes over (Android allows only one), GhostShield
  shows that honestly and does not fight it.
- Blocking restarts after reboot (and after a GhostShield update)
  if you left it on and VPN consent is still granted. For stronger protection, enable Android's
  **Always-on VPN** for GhostShield (Settings → Network → VPN).

### Private DNS tradeoff (important)

Android **Private DNS (DNS-over-TLS) must be set to Off** for local
filtering — "Automatic" also bypasses GhostShield whenever the
network offers encrypted DNS. The app detects the mode and warns.

Alternative: point Private DNS at a filtering resolver's hostname
(e.g. `dns.adguard-dns.com`) and leave GhostShield off. Tradeoffs:
your queries go to that provider, their lists decide what blocks,
and GhostShield's categories/stats don't apply. The two approaches
can't run at the same time. GhostShield links you to the setting
either way; it can't change it for you (Android forbids it).

## Profiles and categories

Profiles genuinely differ by list composition, and set category
defaults (toggles then override):

| Profile | Core list | Categories default |
|---|---|---|
| **Balanced** | StevenBlack unified hosts | Ads, Analytics & fingerprinting, Social |
| **Strict** | HaGeZi Pro | All, incl. phone telemetry |
| **Maximum** | HaGeZi Ultimate | All + extended TikTok list |
| **Custom** | You pick core lists | Your toggles |

Category toggles (Lists tab, plain language):

- **Block ads** — Disconnect *Advertising* category.
- **Block analytics & fingerprinting** — Disconnect *Analytics* +
  *Fingerprinting* categories.
- **Block social media tracking** — Disconnect *Social* category +
  HaGeZi TikTok native-tracker list. May break social-app features;
  the tradeoff is shown before you enable it.

**First-party apex protection:** Disconnect's lists are built for
browser third-party blocking and include main service domains
(`facebook.com`, `tiktok.com`, `x.com`, `gmail.com`, `google.com`,
`youtube.com`, `amazon.com`…). Suffix-blocking those at DNS level
would break the apps/services themselves, not just their tracking —
so GhostShield filters them out of the category lists (entries that
are a company's own site domain, plus a documented protected-apex
list in `Definitions.kt`). Tracking endpoints (`facebook.net`,
`doubleclick.net`, `google-analytics.com`…) are still blocked, the
DNS-curated core lists are unfiltered, and if you want an apex gone
entirely you can add it to your own block list.
- **Block phone maker telemetry** — HaGeZi native-tracker lists for
  Samsung, Xiaomi, Huawei, OPPO/Realme and Vivo. May affect OEM
  cloud/store features.

Note: core lists already contain many ad/analytics domains, so
turning a category off removes its dedicated coverage but doesn't
unblock core-list domains — the **allowlist** (which always wins)
does that. Allowlisting covers subdomains too, and can take a
minute to take effect while Android's DNS cache clears; Home offers
a one-tap "allowlist last blocked" remedy when something breaks.
You can also add your own **custom block** domains, and **check any
domain** on-device (the domain is never sent anywhere).

Stats are real counters only: blocked today/total, today by company
(from Disconnect/native-list owner data; unknown = "Other"), today by
type, most-blocked domains, last blocked. Nothing is fabricated.

## Blocklists stay alive

- Auto-refresh on app open/resume at most every 6 hours (Auto /
  Manual / Off in Settings), plus a manual "Update lists now".
  Manual and Off mean what they say: changing settings never
  triggers a surprise download.
- Only lists your profile/categories actually need are downloaded.
- Every feed shows entry count, health (ok / stale / EXPIRED /
  failed) and last-updated time. Stale lists are labeled stale.
- Sanity thresholds reject truncated/poisoned downloads (per-feed
  minimum + at least half the previous count); feed entries must be
  plausible domains (no wildcards/paths/public-suffix lookalikes);
  redirects must stay on `raw.githubusercontent.com` over HTTPS;
  writes are atomic; a failed refresh keeps the previous cached
  copy. Refresh is single-flight process-wide.
- Before the first download, a small bundled starter set
  (date-labeled in-app) provides basic coverage.

### Sources

- StevenBlack unified hosts — MIT. https://github.com/StevenBlack/hosts
- HaGeZi DNS blocklists (Pro, Ultimate, native-tracker lists) — see
  repo for license. https://github.com/hagezi/dns-blocklists
- Disconnect tracking-protection lists (categories + owning
  company) — CC BY-NC-SA 4.0, **non-commercial use**.
  https://github.com/disconnectme/disconnect-tracking-protection

Feed URLs were verified against the upstream repos on 2026-12-20.
abuse.ch bulk downloads require a personal API key (HTTP 410
without one), so they are a documented planned source, not a dead
endpoint. No domains were invented; every category maps to the
maintained lists above.

## Privacy

- No telemetry, no analytics, no ads, no account, no third-party
  dependencies — official Android APIs only, so "no tracking" is
  auditable in the source.
- Stats, settings, allowlist and downloaded lists stay on the phone
  (`allowBackup=false`). "Today" counters roll over daily; the
  all-time total, most-blocked list (top 200) and last-blocked
  domain are kept until you delete them. **Delete my data**
  (Settings) stops blocking and wipes all of it.
- Screenshot protection (`FLAG_SECURE`) is on by default, toggleable.
- Settings + lists export/import as JSON (import is fully validated
  before anything changes; stats are not exported).
- **Network transparency** (Settings) lists every endpoint the app
  can contact: the blocklist URLs, the manual GitHub Releases update
  check, and your chosen upstream DNS resolver.

## Permissions (each justified)

| Permission | Why |
|---|---|
| `INTERNET` | Download public blocklists, update check, forward allowed DNS queries |
| `ACCESS_NETWORK_STATE` | Read underlying network's DNS servers; notice Wi-Fi/mobile switches |
| `POST_NOTIFICATIONS` | The required foreground-service status notification |
| `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_SPECIAL_USE` | Keep the local VPN filter alive (Android 14+ VPN type) |
| `RECEIVE_BOOT_COMPLETED` | Restart blocking after reboot if left on |

Removed in the slimming: `QUERY_ALL_PACKAGES`, `READ_CONTACTS`.
The VPN consent itself is Android's standard one-time dialog.

## Automated recovery (v0.2.2)

Andrew's rule: GhostShield must not break his apps, and if it ever
might, it gets out of the way **by itself**. Automated recovery is
on by default (Settings → Automated recovery to toggle) and needs
no extra permissions:

- **Connection watchdog.** About once a minute while blocking,
  GhostShield asks the chosen upstream resolver for `example.com`
  (the only query it generates itself; disclosed in the in-app
  network-transparency list) and confirms its own filter wouldn't
  block that domain. Checks are skipped when the network itself is
  down/unvalidated (airplane mode, no signal, captive portal), so
  being offline never counts against it. Three consecutive failures
  trigger a self-heal (re-resolve upstream, rebuild filter) with
  backoff; after two failed heals it **pauses itself** — VPN down,
  DNS normal, notification + log entry, stays off until you turn it
  back on. No silent restart loops.
- **Crash-loop safe mode.** A session marker is committed to disk
  when blocking starts and cleared on every clean stop. If a new
  process finds it still set, the last session died abnormally.
  Three abnormal terminations within 10 minutes → safe mode:
  blocking stays off across reboots/launches with a plain
  explanation, until you explicitly re-enable from Home.
- **Unusual-blocking fallback.** If ≥85% of ≥300 lookups in 5
  minutes are blocked across ≥20 distinct domains (the signature of
  a bad list update; a single tracker-heavy app retrying one domain
  does not trigger it), GhostShield drops itself to Balanced, or
  pauses if already on Balanced, and tells you. Feed updates also
  keep their pre-existing sanity gates: truncated/poisoned downloads
  are rejected and the previous cache kept (atomic writes), so a
  bad update never replaces good lists.
- **First-run test mode.** Home suggests a 10-minute Balanced test
  that turns itself off, so you can prove nothing breaks before
  committing. Balanced is the safe default throughout.
- **Quick allowlist.** Home lists recently blocked domains;
  the notification's "Allow last blocked" allowlists the most
  recent one. The culprit when something breaks is usually there.
- **Recovery screen** (Settings): what recovery does, recent
  recovery events, Turn off now, Reset to Balanced + clear custom
  blocks, Delete my data, and guided manual exits (Android VPN
  settings, uninstall, restoring Private DNS to Automatic).

Honest limits: recovery sees DNS health, crash markers, and
aggregate block rates — it cannot see inside an app, so it cannot
detect every breakage (e.g. one feature needing one blocked
endpoint). The off switch (app, notification, Android VPN settings)
remains the ultimate recovery, and uninstalling removes GhostShield
completely; it never modifies other apps or system settings, so
there is nothing to "un-brick."

## Limitations

- DNS-level only: can't block in-app ads served from the same domain
  as content, first-party collection, or anything inside encrypted
  traffic. **YouTube ads** are served from the same Google domains
  as the video, so DNS blocking can't strip them without breaking
  playback — browser content blockers (Brave, uBlock) work inside
  the page; GhostShield works at the DNS door for apps/trackers.
  There is no YouTube-ad feature, and we won't pretend otherwise.
- Apps with built-in encrypted DNS (DoH) bypass the filter, as does
  Android Private DNS (see above) and TCP DNS (only UDP DNS is
  intercepted; truncated-answer TCP retries go direct).
- Strict/Maximum and the social/phone-telemetry categories can break
  app features. Allowlist what breaks.
- Only one VPN can run at a time; GhostShield yields to another VPN
  and says so.
- List coverage is only as good as the upstream lists; absence of a
  domain isn't proof it's harmless.

## Building / installing

- **GitHub Actions** (`.github/workflows/build-apk.yml`) builds on
  push to `main`: download the `project-ghostshield-debug-apk`
  artifact and install it. CI runs with least-privilege permissions
  (`contents: read`).
- The repo intentionally contains no binary `gradle-wrapper.jar`
  (all files are UTF-8 text); CI installs pinned Gradle 8.7.
  Locally: `gradle assembleDebug` with JDK 17 + Android SDK 34.
- **Signing:** the debug APK is debug-signed and debuggable —
  fine for personal use, not a release. For a signed release, add
  repository secrets `GHOSTSHIELD_KEYSTORE_BASE64`,
  `GHOSTSHIELD_KEYSTORE_PASSWORD`, `GHOSTSHIELD_KEY_ALIAS`,
  `GHOSTSHIELD_KEY_PASSWORD` and CI produces a signed release APK.
  Without them the release build is unsigned (documented fallback).
  No keystore is ever committed.
- Release minification is intentionally **off**: enum names are
  persisted in SharedPreferences and read back with `valueOf()`, so
  obfuscation needs keep-rules plus on-device testing first.
- Update check queries GitHub Releases for
  `lebowskism-beep/project-ghostshield` and only surfaces a link;
  it never auto-installs. A 404 is reported honestly.
- Plain-JVM tests (DNS packet parsing/NXDOMAIN/checksums, malformed
  packet handling, protected-apex and feed-domain validation, and
  the automated-recovery state machines — watchdog, crash-loop,
  spike monitor) live
  in `tests/GhostShieldJvmTest.kt` with run instructions in its
  header; CI runs them when `kotlinc` is available on the runner.

## License

**TODO — Andrew's choice.** No LICENSE file yet. Note the Disconnect
lists are CC BY-NC-SA (non-commercial), which constrains how this
app could be distributed commercially regardless of the code license.

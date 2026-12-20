package com.projectghostshield.app

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import com.projectghostshield.app.intel.APP_VERSION
import com.projectghostshield.app.intel.DefinitionsManager
import com.projectghostshield.app.intel.ReleaseChecker
import com.projectghostshield.app.intel.UpdateMode
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Calm, simple UI for the slim GhostShield: three tabs (Home, Lists,
 * Settings), plain language, one big on/off. All complexity — profiles,
 * categories, feeds — lives under Lists; Home answers one question:
 * "am I blocking, and how much?"
 *
 * Honesty in the UI: status comes from the service itself, stats are
 * real counters, stale lists say so, and the limits of DNS blocking
 * (first-party collection, encrypted DNS bypass, Private DNS) are
 * stated before the user enables aggressive options, not buried.
 */
class MainActivity : Activity() {

    private enum class Tab { HOME, LISTS, SETTINGS }

    private var tab = Tab.HOME
    private lateinit var store: Store
    private lateinit var definitions: DefinitionsManager
    private var refreshing = false
    private var refreshNote: String? = null
    private var checkerInput = ""
    private var checkerResult: String? = null
    private var allowInput = ""
    private var customInput = ""
    private var pendingTestMinutes = 0
    private var updateCheckNote: String? = null
    private var updateReleaseUrl: String? = null
    private var scrollView: ScrollView? = null
    /** Boot-sequence flourish shows once per process, static
     *  (no animation — battery/reduced-motion friendly), and is
     *  dismissible; it never blocks the on/off switch below it. */
    private var bootShown = false
    /** Cached engine for the domain checker; rebuilding it per check
     *  re-reads up to ~300k domains from disk. Invalidated whenever
     *  the filter configuration or lists change. */
    @Volatile private var checkerEngine: FilterEngine? = null

    // Live stats refresh: while resumed, update ONLY the Home stats
    // TextViews in place every ~2s. Deliberately not a full render():
    // rebuilding the view tree would clobber EditText input/focus
    // (domain checker, allowlist fields) and steal TalkBack focus.
    // Views are nulled on every render() and re-set by renderHome(),
    // so the ticker never touches detached views.
    private val statsHandler = Handler(Looper.getMainLooper())
    private var blockedStatsView: TextView? = null
    private var queriesStatsView: TextView? = null
    private var byOwnerView: TextView? = null
    private var bySourceView: TextView? = null
    private var topDomainsView: TextView? = null
    private var lastBlockedView: TextView? = null
    // Animated binary strip: ~250ms text-only updates to one
    // accessibility-hidden TextView, only while resumed, static
    // when animator duration scale is 0 (reduced motion).
    private var binaryStripView: TextView? = null
    private var binaryTick = 0
    private val binaryTicker = object : Runnable {
        override fun run() {
            if (isDestroyed || isFinishing) return
            binaryStripView?.text = BinaryStrip.frame(binaryTick++)
            statsHandler.postDelayed(this, BINARY_REFRESH_MS)
        }
    }
    private val statsTicker = object : Runnable {
        override fun run() {
            if (isDestroyed || isFinishing) return
            updateStatsViews()
            statsHandler.postDelayed(this, STATS_REFRESH_MS)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = Store(this)
        definitions = DefinitionsManager(this)
        applyScreenshotProtection()
        tab = Tab.values().getOrElse(
            savedInstanceState?.getInt(KEY_TAB) ?: 0
        ) { Tab.HOME }
        VpnState.listener = {
            runOnUiThread { if (!isDestroyed && !isFinishing) render() }
        }
        render()
        maybeAutoRefresh()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(KEY_TAB, tab.ordinal)
    }

    override fun onResume() {
        super.onResume()
        render()
        statsHandler.removeCallbacks(statsTicker)
        statsHandler.postDelayed(statsTicker, STATS_REFRESH_MS)
        statsHandler.removeCallbacks(binaryTicker)
        if (animationsEnabled()) {
            statsHandler.postDelayed(binaryTicker, BINARY_REFRESH_MS)
        }
        // Lists can go stale while the app sits in recents; the 6h
        // throttle inside autoRefreshDue keeps this cheap.
        maybeAutoRefresh()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        if (tab != Tab.HOME) {
            tab = Tab.HOME
            render()
        } else {
            @Suppress("DEPRECATION")
            super.onBackPressed()
        }
    }

    override fun onPause() {
        statsHandler.removeCallbacks(statsTicker)
        statsHandler.removeCallbacks(binaryTicker)
        super.onPause()
    }

    override fun onDestroy() {
        statsHandler.removeCallbacks(statsTicker)
        statsHandler.removeCallbacks(binaryTicker)
        VpnState.listener = null
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(
        requestCode: Int,
        resultCode: Int,
        data: Intent?
    ) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VPN_CONSENT) {
            if (resultCode == RESULT_OK) {
                GhostShieldVpnService.start(
                    this, userInitiated = true,
                    testMinutes = pendingTestMinutes
                )
                pendingTestMinutes = 0
            } else {
                toast(
                    "VPN permission declined — blocking stays off. " +
                        "GhostShield needs it to filter DNS on-device."
                )
            }
            render()
        }
    }

    // ------------------------------------------------------------ rendering

    private fun render() {
        binaryStripView = null
        blockedStatsView = null
        queriesStatsView = null
        byOwnerView = null
        bySourceView = null
        topDomainsView = null
        lastBlockedView = null
        val previousScroll = scrollView?.scrollY ?: 0
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(BG)
        }
        root.addView(header())
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(8), dp(16), dp(24))
        }
        when (tab) {
            Tab.HOME -> renderHome(content)
            Tab.LISTS -> renderLists(content)
            Tab.SETTINGS -> renderSettings(content)
        }
        scroll.addView(content)
        scrollView = scroll
        root.addView(
            scroll,
            LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
            )
        )
        root.addView(tabBar())
        setContentView(root)
        if (previousScroll > 0) {
            scroll.post { scroll.scrollTo(0, previousScroll) }
        }
    }

    private fun header(): View {
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(20), dp(16), dp(4))
            addView(text("> GHOSTSHIELD_", 28f, ACCENT, bold = true))
            binaryStripView = text(
                BinaryStrip.frame(binaryTick), 11f, DIM
            ).apply {
                importantForAccessibility =
                    View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            addView(binaryStripView)
            addView(
                text(
                    "Blocks known tracker, ad, social-tracking and " +
                        "phone-telemetry domains — on this phone only.",
                    14f, MUTED
                )
            )
        }
    }

    private fun tabBar(): View {
        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            background = panelDrawable()
            setPadding(dp(8), dp(8), dp(8), dp(12))
            for (candidate in Tab.values()) {
                val button = Button(this@MainActivity).apply {
                    text = "[" + candidate.name + "]"
                    typeface = Typeface.MONOSPACE
                    isAllCaps = false
                    setTextColor(
                        if (candidate == tab) ACCENT else MUTED
                    )
                    isSelected = candidate == tab
                    contentDescription = candidate.name.lowercase()
                        .replaceFirstChar { it.uppercase() } +
                        if (candidate == tab) " tab, selected" else " tab"
                    setBackgroundColor(Color.TRANSPARENT)
                    setOnClickListener {
                        tab = candidate
                        render()
                    }
                }
                addView(
                    button,
                    LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f
                    )
                )
            }
        }
    }

    // ----------------------------------------------------------------- home

    private fun renderHome(content: LinearLayout) {
        if (!bootShown) {
            val boot = card(content)
            boot.addView(
                text(
                    "[BOOT] ghostshield v$APP_VERSION\n" +
                        "[OK] filter engine loaded\n" +
                        "[OK] automated recovery armed\n" +
                        "[OK] no telemetry. no accounts. local only.",
                    13f, ACCENT
                )
            )
            boot.addView(button("Skip boot sequence") {
                bootShown = true
                render()
            }, matchWidth(top = 8))
        }
        val status = currentStatus()
        val stats = store.stats()
        val card = card(content)

        val (headline, detail) = when (status) {
            VpnStatus.ON -> "[OK] Blocking is on" to
                (VpnState.note ?: "Filtering DNS on this phone.")
            VpnStatus.STARTING -> "[...] Starting…" to
                "Setting up the local DNS filter."
            VpnStatus.OFF -> "[OFF] Blocking is off" to
                (store.lastStatusNote
                    ?: "Trackers and ads can reach this phone.")
            VpnStatus.REVOKED -> "[OFF] Blocking is off" to
                (VpnState.note ?: store.lastStatusNote
                    ?: "Another VPN took over.")
            VpnStatus.ERROR -> "[ERR] Blocking stopped" to
                (VpnState.note ?: store.lastStatusNote
                    ?: "The filter stopped; DNS is back to normal.")
            VpnStatus.PAUSED -> "[!] Protection paused itself" to
                (VpnState.note ?: store.lastStatusNote
                    ?: "Automated recovery turned blocking off " +
                        "to protect your connection/apps. Your " +
                        "connection is normal.")
        }
        card.addView(
            text(
                headline, 22f,
                if (status == VpnStatus.ON) GOOD else TEXT, bold = true
            )
        )
        card.addView(text(detail, 14f, MUTED))

        val toggle = Button(this).apply {
            text = if (status == VpnStatus.ON ||
                status == VpnStatus.STARTING
            ) {
                "Turn blocking off"
            } else {
                "Turn blocking on"
            }
            isAllCaps = false
            textSize = 17f
            setPadding(dp(16), dp(14), dp(16), dp(14))
            styleTerminalButton(
                this, primary = status != VpnStatus.ON &&
                    status != VpnStatus.STARTING
            )
            setOnClickListener {
                if (status == VpnStatus.ON ||
                    status == VpnStatus.STARTING
                ) {
                    GhostShieldVpnService.stop(this@MainActivity)
                    VpnState.update(VpnStatus.OFF, null)
                    render()
                } else {
                    startBlocking()
                }
            }
        }
        card.addView(toggle, matchWidth(top = 12))

        // Stats views are always created (hidden when empty) and
        // kept by reference so the 2s ticker can update them in
        // place without a full re-render. See updateStatsViews().
        blockedStatsView = text("", 16f, TEXT, bold = true)
            .apply { setPadding(0, dp(14), 0, 0) }
        card.addView(blockedStatsView)
        queriesStatsView = text("", 14f, MUTED)
        card.addView(queriesStatsView)
        byOwnerView = text("", 14f, MUTED)
        card.addView(byOwnerView)
        bySourceView = text("", 14f, MUTED)
        card.addView(bySourceView)
        topDomainsView = text("", 14f, MUTED)
        card.addView(topDomainsView)
        lastBlockedView = text("", 14f, MUTED)
        card.addView(lastBlockedView)
        updateStatsViews(stats)
        stats.lastBlockedDomain?.let { domain ->
            // Remedy path: if blocking just broke something, the
            // culprit is usually the most recent block. One tap to
            // allowlist it (with confirmation — it may be a tracker
            // doing exactly what you wanted blocked).
            if (domain !in store.allowlist()) {
                card.addView(
                    button("Something broke? Allowlist $domain") {
                        AlertDialog.Builder(this@MainActivity)
                            .setTitle("Allowlist $domain?")
                            .setMessage(
                                "This domain (and its subdomains) " +
                                    "will never be blocked. Use this " +
                                    "if blocking broke an app or site " +
                                    "you need. It can take a minute " +
                                    "to take effect while Android's " +
                                    "DNS cache clears."
                            )
                            .setPositiveButton("Allowlist") { _, _ ->
                                store.addToAllowlist(domain)
                                onFilterConfigChanged()
                            }
                            .setNegativeButton("Cancel", null)
                            .show()
                    },
                    matchWidth(top = 8)
                )
            }
        }
        card.addView(
            text(
                "Profile: ${store.profile.label} · " +
                    definitionsFreshnessLine(),
                13f, MUTED
            ).apply { setPadding(0, dp(10), 0, 0) }
        )

        // First run: suggest a timed test on Balanced so Andrew can
        // prove nothing breaks before committing. Auto-off is the
        // recovery path, built in.
        if (!store.hasEverEnabledBlocking &&
            status != VpnStatus.ON && status != VpnStatus.STARTING
        ) {
            val test = card(content)
            test.addView(
                text("First time? Try test mode", 16f, TEXT, bold = true)
            )
            test.addView(
                text(
                    "Blocking turns on (Balanced, the safe default) " +
                        "for 10 minutes, then turns itself off. " +
                        "Use your apps normally. If anything breaks, " +
                        "the notification's \"Turn off\" and \"Allow " +
                        "last blocked\" buttons fix it instantly — " +
                        "and automated recovery pauses GhostShield " +
                        "by itself if DNS or blocking looks wrong.",
                    14f, MUTED
                )
            )
            test.addView(
                button("Start 10-minute test (Balanced)") {
                    if (store.profile != Profile.BALANCED) {
                        store.profile = Profile.BALANCED
                        store.applyProfileDefaults(Profile.BALANCED)
                        checkerEngine = null
                    }
                    startBlocking(testMinutes = 10)
                },
                matchWidth(top = 8)
            )
        }

        // Recently blocked quick-allowlist: when breakage is
        // suspected, the culprit is usually in this short list.
        val recent = store.recentBlockedDomains()
            .filter { it !in store.allowlist() }
            .take(5)
        if (recent.isNotEmpty()) {
            val recentCard = card(content)
            recentCard.addView(
                text(
                    "Recently blocked — something broke?",
                    16f, TEXT, bold = true
                )
            )
            recentCard.addView(
                text(
                    "Tap a domain to allowlist it (never blocked " +
                        "again). Newest first.",
                    13f, MUTED
                )
            )
            for (domain in recent) {
                recentCard.addView(
                    button("Allow $domain") {
                        store.addToAllowlist(domain)
                        onFilterConfigChanged()
                        toast("$domain allowlisted")
                    },
                    matchWidth(top = 6)
                )
            }
        }

        privateDnsMode()?.let { mode ->
            if (mode != "off") {
                val warning = card(content)
                warning.addView(
                    text(
                        "Private DNS is ${privateDnsLabel(mode)} — " +
                            "blocking won't work", 16f, WARN, bold = true
                    )
                )
                warning.addView(
                    text(
                        "Android's Private DNS sends queries around " +
                            "GhostShield's local filter, even on " +
                            "\"Automatic\". Set Private DNS to Off for " +
                            "GhostShield blocking. (Alternative: point " +
                            "Private DNS at a filtering resolver instead " +
                            "— see Settings for the tradeoffs.)",
                        14f, MUTED
                    )
                )
                warning.addView(
                    button("Open network settings") {
                        openPrivateDnsSettings()
                    },
                    matchWidth(top = 8)
                )
            }
        }

        val setupDone = VpnService.prepare(this) == null &&
            neededFeedIds().all { definitions.hasCached(it) } &&
            privateDnsMode() == "off"
        if (setupDone) {
            val done = card(content)
            done.addView(
                text(
                    "✓ Setup complete — VPN permission granted, " +
                        "lists downloaded, Private DNS off.",
                    14f, MUTED
                )
            )
            renderLimitsCard(content)
            return
        }
        val setup = card(content)
        setup.addView(text("Setup", 16f, TEXT, bold = true))
        setup.addView(
            text(
                checklistLine(
                    VpnService.prepare(this) == null,
                    "VPN permission granted (asked when you first " +
                        "turn blocking on)"
                ), 14f, MUTED
            )
        )
        val needed = neededFeedIds()
        val downloaded = needed.count { definitions.hasCached(it) }
        setup.addView(
            text(
                checklistLine(
                    downloaded == needed.size,
                    "Blocklists downloaded ($downloaded of " +
                        "${needed.size} needed for your settings" +
                        if (downloaded == 0) {
                            "; bundled starter set " +
                                "(${DefinitionsManager.STARTER_DATE}) " +
                                "until then"
                        } else {
                            ""
                        } + ")"
                ), 14f, MUTED
            )
        )
        setup.addView(
            text(
                checklistLine(
                    privateDnsMode() == "off",
                    "Private DNS set to Off"
                ), 14f, MUTED
            )
        )
        setup.addView(
            text(
                "Tip: for blocking that survives reboots and can't be " +
                    "switched off by accident, enable Always-on VPN " +
                    "for GhostShield in Android Settings → Network " +
                    "→ VPN.",
                13f, MUTED
            ).apply { setPadding(0, dp(8), 0, 0) }
        )

        renderLimitsCard(content)
    }

    private fun renderLimitsCard(content: LinearLayout) {
        val limits = card(content)
        limits.addView(text("What this can and can't do", 16f, TEXT, bold = true))
        limits.addView(
            text(
                "GhostShield blocks known tracking/telemetry " +
                    "endpoints at DNS level. It cannot stop what an " +
                    "app collects inside itself and sends to its own " +
                    "servers (for example, the Facebook app talking " +
                    "to facebook.com), see inside encrypted traffic, " +
                    "or block ads served from the same domain as the " +
                    "content. YouTube ads, for example, come from the " +
                    "same Google domains as the video itself, so DNS " +
                    "blocking can't remove them without breaking " +
                    "playback — browser blockers (Brave, uBlock) work " +
                    "inside the page; GhostShield works at the DNS " +
                    "door for apps and trackers. Apps with built-in " +
                    "encrypted DNS bypass it. Blocking known Meta / " +
                    "TikTok / Google tracking endpoints is real " +
                    "protection — it just isn't total, and we won't " +
                    "pretend otherwise.",
                14f, MUTED
            )
        )
    }

    // ---------------------------------------------------------------- lists

    private fun renderLists(content: LinearLayout) {
        val profiles = card(content)
        profiles.addView(text("Blocking strength", 16f, TEXT, bold = true))
        profiles.addView(
            text(
                "Picking a profile sets the category toggles below " +
                    "to its defaults; you can then adjust them.",
                13f, MUTED
            )
        )
        for (profile in Profile.values()) {
            val selected = store.profile == profile
            val row = Button(this).apply {
                text = (if (selected) "● " else "○ ") +
                    "${profile.label} — ${profile.blurb}"
                isAllCaps = false
                gravity = Gravity.START
                setTextColor(if (selected) ACCENT else TEXT)
                typeface = Typeface.MONOSPACE
                setBackgroundColor(Color.TRANSPARENT)
                setOnClickListener { pickProfile(profile) }
            }
            profiles.addView(row, matchWidth())
        }
        if (store.profile == Profile.CUSTOM) {
            profiles.addView(
                text("Core lists for Custom:", 14f, TEXT, bold = true)
                    .apply { setPadding(0, dp(8), 0, 0) }
            )
            profiles.addView(
                text(
                    "If none are selected, the StevenBlack core " +
                        "list is used — blocking is never silently " +
                        "empty.",
                    13f, MUTED
                )
            )
            val chosen = store.customCoreFeedIds()
            for (feedId in DefinitionsManager.CORE_FEED_IDS) {
                val feed = DefinitionsManager.SOURCES
                    .first { it.id == feedId }
                profiles.addView(
                    switchRow(feed.name, feedId in chosen) { enabled ->
                        val updated = chosen.toMutableSet()
                        if (enabled) updated += feedId else updated -= feedId
                        store.setCustomCoreFeedIds(updated)
                        onFilterConfigChanged()
                    }
                )
            }
        }

        val categories = card(content)
        categories.addView(
            text("What to block", 16f, TEXT, bold = true)
        )
        categories.addView(
            text(
                "Each toggle adds dedicated maintained-list coverage. " +
                    "The core list already blocks many ad/analytics " +
                    "domains, so turning a toggle off doesn't unblock " +
                    "those — use the allowlist for exceptions.",
                13f, MUTED
            )
        )
        val enabled = store.categoriesEnabled()
        for (category in Category.values()) {
            categories.addView(
                switchRow(
                    "${category.label}\n${category.blurb}",
                    category in enabled
                ) { on -> toggleCategory(category, on) }
            )
        }

        renderDomainListCard(
            content,
            title = "Allowlist (never block)",
            blurb = "Domains here always win, including their " +
                "subdomains — use this when blocking breaks " +
                "something you need. Changes can take a minute " +
                "while Android's DNS cache clears.",
            entries = store.allowlist(),
            input = allowInput,
            onInput = { allowInput = it },
            onAdd = {
                val added = store.addToAllowlist(allowInput)
                if (added == null) {
                    toast("Not a valid domain (or already listed).")
                } else {
                    allowInput = ""
                    onFilterConfigChanged()
                }
            },
            onRemove = { domain ->
                store.removeFromAllowlist(domain)
                onFilterConfigChanged()
            }
        )

        renderDomainListCard(
            content,
            title = "Your block list",
            blurb = "Extra domains you want blocked, on top of the " +
                "lists. The allowlist still wins over these.",
            entries = store.customBlocks(),
            input = customInput,
            onInput = { customInput = it },
            onAdd = {
                val added = store.addToCustomBlocks(customInput)
                if (added == null) {
                    toast("Not a valid domain (or already listed).")
                } else {
                    customInput = ""
                    onFilterConfigChanged()
                }
            },
            onRemove = { domain ->
                store.removeFromCustomBlocks(domain)
                onFilterConfigChanged()
            }
        )

        val checker = card(content)
        checker.addView(text("Check a domain", 16f, TEXT, bold = true))
        checker.addView(
            text(
                "Looked up on this phone only — the domain is never " +
                    "sent anywhere.",
                13f, MUTED
            )
        )
        val checkerField = EditText(this).apply {
            hint = "e.g. graph.facebook.com"
            setText(checkerInput)
            setTextColor(TEXT)
            setHintTextColor(MUTED)
            typeface = Typeface.MONOSPACE
            addTextChangedListener(simpleWatcher { checkerInput = it })
        }
        checker.addView(checkerField, matchWidth(top = 8))
        checker.addView(
            button("Check") {
                checkerInput = checkerField.text.toString()
                runDomainCheck()
            },
            matchWidth(top = 8)
        )
        checkerResult?.let {
            checker.addView(
                text(it, 14f, TEXT).apply { setPadding(0, dp(8), 0, 0) }
            )
        }

        val feeds = card(content)
        feeds.addView(text("Blocklists", 16f, TEXT, bold = true))
        feeds.addView(text(definitionsFreshnessLine(), 13f, MUTED))
        val needed = neededFeedIds()
        for (status in definitions.statuses()) {
            val inUse = status.source.id in needed
            feeds.addView(
                text(
                    "${if (inUse) "●" else "○"} ${status.source.name}\n" +
                        "    ${status.entryCount} entries · " +
                        "${status.health()}" +
                        if (status.lastSuccessMillis > 0) {
                            " · updated " +
                                formatDateTime(status.lastSuccessMillis)
                        } else {
                            ""
                        } +
                        (status.lastError?.let { "\n    Last error: $it" }
                            ?: "") +
                        "\n    ${status.source.attribution}",
                    13f, if (inUse) TEXT else MUTED
                ).apply { setPadding(0, dp(8), 0, 0) }
            )
        }
        feeds.addView(
            text(
                "● = used by your current profile/categories. Only " +
                    "needed lists are downloaded.",
                13f, MUTED
            ).apply { setPadding(0, dp(8), 0, 0) }
        )
        val updateButton = button(
            if (refreshing) "Updating lists…" else "Update lists now"
        ) { refreshLists() }
        updateButton.isEnabled = !refreshing
        feeds.addView(updateButton, matchWidth(top = 8))
        refreshNote?.let {
            feeds.addView(
                text(it, 13f, MUTED).apply { setPadding(0, dp(6), 0, 0) }
            )
        }
    }

    private fun renderDomainListCard(
        content: LinearLayout,
        title: String,
        blurb: String,
        entries: List<String>,
        input: String,
        onInput: (String) -> Unit,
        onAdd: () -> Unit,
        onRemove: (String) -> Unit
    ) {
        val card = card(content)
        card.addView(text(title, 16f, TEXT, bold = true))
        card.addView(text(blurb, 13f, MUTED))
        if (entries.isEmpty()) {
            card.addView(text("(none yet)", 14f, MUTED))
        }
        for (domain in entries) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            row.addView(
                text(domain, 14f, TEXT),
                LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f
                )
            )
            row.addView(button("Remove") { onRemove(domain) })
            card.addView(row, matchWidth())
        }
        val field = EditText(this).apply {
            hint = "domain to add"
            setText(input)
            setTextColor(TEXT)
            setHintTextColor(MUTED)
            typeface = Typeface.MONOSPACE
            addTextChangedListener(simpleWatcher { onInput(it) })
        }
        card.addView(field, matchWidth(top = 8))
        card.addView(
            button("Add") {
                onInput(field.text.toString())
                onAdd()
            },
            matchWidth(top = 8)
        )
    }

    // ------------------------------------------------------------- settings

    /**
     * Automated recovery, in plain language: what it does, what it
     * last did, and the manual exits. Andrew's rule: GhostShield
     * must not break his apps — if it might, it gets out of the way.
     */
    private fun renderRecoveryCard(content: LinearLayout) {
        val recovery = card(content)
        recovery.addView(
            text("Automated recovery", 16f, TEXT, bold = true)
        )
        recovery.addView(
            switchRow(
                "Automated recovery\nGhostShield watches itself " +
                    "and backs off before it can break your " +
                    "connection or apps.",
                store.automatedRecoveryEnabled
            ) { on ->
                store.automatedRecoveryEnabled = on
                render()
            }
        )
        recovery.addView(
            text(
                "What it does, automatically:\n" +
                    "• Connection watchdog: checks about once a " +
                    "minute that DNS still works. Repeated " +
                    "failure → automatic retries → protection " +
                    "pauses itself and tells you. It stays off " +
                    "until you turn it back on.\n" +
                    "• Crash-loop safe mode: if GhostShield " +
                    "crashes repeatedly, it stays off (even " +
                    "after reboot) with an explanation here, " +
                    "instead of restart-looping.\n" +
                    "• Unusual-blocking fallback: if an abnormal " +
                    "share of lookups is suddenly blocked " +
                    "(possible bad list update), it drops to " +
                    "Balanced, or pauses if already there.\n" +
                    "What it can't do: see inside an app. If one " +
                    "feature needs one blocked domain, use " +
                    "\"Allow last blocked\" in the notification " +
                    "or the recently-blocked list on Home.",
                13f, MUTED
            )
        )
        if (store.safeMode) {
            recovery.addView(
                text(
                    "Safe mode is ON: blocking stayed off after " +
                        "repeated crashes. Turning blocking on " +
                        "from Home clears safe mode.",
                    14f, WARN, bold = true
                ).apply { setPadding(0, dp(8), 0, 0) }
            )
        }
        val events = store.recoveryEvents().takeLast(5).reversed()
        if (events.isEmpty()) {
            recovery.addView(
                text(
                    "No recovery events yet — GhostShield has " +
                        "never had to back off.",
                    13f, MUTED
                ).apply { setPadding(0, dp(8), 0, 0) }
            )
        } else {
            recovery.addView(
                text(
                    "Recent recovery events:",
                    13f, TEXT, bold = true
                ).apply { setPadding(0, dp(8), 0, 0) }
            )
            for (event in events) {
                recovery.addView(
                    text(
                        "• ${event.type.label} — " +
                            formatDateTime(event.atMillis),
                        13f, MUTED
                    )
                )
            }
        }
        val status = currentStatus()
        if (status == VpnStatus.ON || status == VpnStatus.STARTING) {
            recovery.addView(
                button("Turn blocking off now") {
                    GhostShieldVpnService.stop(this)
                    VpnState.update(VpnStatus.OFF, null)
                    render()
                },
                matchWidth(top = 8)
            )
        }
        recovery.addView(
            button("Reset to Balanced + clear custom blocks") {
                AlertDialog.Builder(this)
                    .setTitle("Reset to Balanced?")
                    .setMessage(
                        "Profile returns to Balanced (safe " +
                            "default) and your custom block list " +
                            "is cleared. Your allowlist and stats " +
                            "are kept."
                    )
                    .setPositiveButton("Reset") { _, _ ->
                        store.profile = Profile.BALANCED
                        store.applyProfileDefaults(Profile.BALANCED)
                        store.clearCustomBlocks()
                        onFilterConfigChanged()
                        toast("Back to Balanced")
                    }
                    .setNegativeButton("Cancel", null)
                    .show()
            },
            matchWidth(top = 8)
        )
        recovery.addView(
            text(
                "Manual exits, always available:\n" +
                    "• Notification → \"Turn off\"\n" +
                    "• Android Settings → Network → VPN → " +
                    "GhostShield → Disconnect\n" +
                    "• Uninstall GhostShield: everything it did " +
                    "is gone; it never changed other apps or " +
                    "system settings.\n" +
                    "• Private DNS: if you set it to Off for " +
                    "GhostShield, you can set it back to " +
                    "Automatic in network settings any time.",
                13f, MUTED
            ).apply { setPadding(0, dp(8), 0, 0) }
        )
        recovery.addView(
            button("Open network settings") {
                openPrivateDnsSettings()
            },
            matchWidth(top = 8)
        )
    }

    private fun renderSettings(content: LinearLayout) {
        val updates = card(content)
        updates.addView(text("List updates", 16f, TEXT, bold = true))
        for (mode in UpdateMode.values()) {
            val selected = definitions.updateMode == mode
            val row = Button(this).apply {
                text = (if (selected) "● " else "○ ") + mode.label
                isAllCaps = false
                gravity = Gravity.START
                setTextColor(if (selected) ACCENT else TEXT)
                typeface = Typeface.MONOSPACE
                setBackgroundColor(Color.TRANSPARENT)
                setOnClickListener {
                    definitions.updateMode = mode
                    render()
                }
            }
            updates.addView(row, matchWidth())
        }

        val upstreamCard = card(content)
        upstreamCard.addView(
            text("Upstream DNS resolver", 16f, TEXT, bold = true)
        )
        upstreamCard.addView(
            text(
                "Allowed queries are forwarded here. The resolver " +
                    "sees those queries — that's how DNS works. " +
                    "Blocked queries never leave the phone. " +
                    "GhostShield has no server of its own.",
                13f, MUTED
            )
        )
        for (upstream in Upstream.values()) {
            val selected = store.upstream == upstream
            val row = Button(this).apply {
                text = (if (selected) "● " else "○ ") + upstream.label
                isAllCaps = false
                gravity = Gravity.START
                setTextColor(if (selected) ACCENT else TEXT)
                typeface = Typeface.MONOSPACE
                setBackgroundColor(Color.TRANSPARENT)
                setOnClickListener {
                    store.upstream = upstream
                    GhostShieldVpnService.reloadIfRunning()
                    render()
                }
            }
            upstreamCard.addView(row, matchWidth())
        }

        val privateDns = card(content)
        privateDns.addView(text("Private DNS", 16f, TEXT, bold = true))
        val mode = privateDnsMode()
        privateDns.addView(
            text(
                "Current setting: ${privateDnsLabel(mode)}. For " +
                    "GhostShield's local filtering, Private DNS must " +
                    "be Off — \"Automatic\" also bypasses the filter " +
                    "whenever the network offers encrypted DNS.",
                14f, MUTED
            )
        )
        privateDns.addView(
            text(
                "Alternative: set Private DNS to a filtering " +
                    "resolver's hostname (for example " +
                    "dns.adguard-dns.com) and leave GhostShield off. " +
                    "Tradeoffs: your queries go to that provider, " +
                    "their lists decide what blocks, and GhostShield " +
                    "stats/categories don't apply. The two approaches " +
                    "can't run at the same time.",
                14f, MUTED
            ).apply { setPadding(0, dp(6), 0, 0) }
        )
        privateDns.addView(
            button("Open network settings") { openPrivateDnsSettings() },
            matchWidth(top = 8)
        )

        renderRecoveryCard(content)

        val transparency = card(content)
        transparency.addView(
            text("Network transparency", 16f, TEXT, bold = true)
        )
        transparency.addView(
            text(
                "Every network endpoint GhostShield can contact. " +
                    "No telemetry, no analytics, no ads, no account. " +
                    "List/update fetches are plain GETs of public " +
                    "files; the server sees your IP address, as with " +
                    "any web request.",
                13f, MUTED
            )
        )
        for (source in DefinitionsManager.SOURCES) {
            transparency.addView(
                text(
                    "• ${source.name}\n    ${source.url}",
                    12f, MUTED
                ).apply { setPadding(0, dp(6), 0, 0) }
            )
        }
        transparency.addView(
            text(
                "• GitHub Releases update check (manual)\n" +
                    "    ${ReleaseChecker.ENDPOINT}",
                12f, MUTED
            ).apply { setPadding(0, dp(6), 0, 0) }
        )
        transparency.addView(
            text(
                "• Your upstream DNS resolver " +
                    "(${store.upstream.label}) — receives allowed " +
                    "DNS queries on port 53 while blocking is on. " +
                    "If you picked the system default and it cannot " +
                    "be read, GhostShield falls back to Cloudflare " +
                    "1.1.1.1 and says so on the Home status line.",
                12f, MUTED
            ).apply { setPadding(0, dp(6), 0, 0) }
        )
        transparency.addView(
            text(
                "• Automated-recovery health check: while " +
                    "blocking is on, GhostShield asks your " +
                    "upstream resolver for example.com about " +
                    "once a minute to prove DNS still works. " +
                    "That's the only query GhostShield itself " +
                    "generates.",
                12f, MUTED
            ).apply { setPadding(0, dp(6), 0, 0) }
        )

        val privacy = card(content)
        privacy.addView(text("Privacy", 16f, TEXT, bold = true))
        privacy.addView(
            switchRow(
                "Screenshot protection\nBlocks screenshots and " +
                    "hides GhostShield in the recents preview.",
                store.screenshotProtection
            ) { on ->
                store.screenshotProtection = on
                applyScreenshotProtection()
                render()
            }
        )
        privacy.addView(
            text(
                "Blocked-domain stats (counts, top domains, last " +
                    "blocked) are stored only on this phone and " +
                    "cleared by Delete my data.",
                13f, MUTED
            )
        )

        val data = card(content)
        data.addView(text("Your settings", 16f, TEXT, bold = true))
        data.addView(
            button("Export settings & lists") { exportSettings() },
            matchWidth(top = 8)
        )
        data.addView(
            button("Import settings & lists") { importSettingsDialog() },
            matchWidth(top = 8)
        )
        data.addView(
            button("Delete my data") { deleteMyDataDialog() },
            matchWidth(top = 8)
        )

        val about = card(content)
        about.addView(text("About", 16f, TEXT, bold = true))
        about.addView(
            text(
                "GhostShield $APP_VERSION — tracker/ad blocking via " +
                    "a local, on-device VPN that filters DNS only. " +
                    "No other traffic is captured. Zero third-party " +
                    "dependencies; official Android APIs only.",
                14f, MUTED
            )
        )
        about.addView(
            button("Check for updates") { checkForUpdates() },
            matchWidth(top = 8)
        )
        updateCheckNote?.let { note ->
            about.addView(
                text(note, 14f, MUTED)
                    .apply { setPadding(0, dp(6), 0, 0) }
            )
        }
        updateReleaseUrl?.let { url ->
            about.addView(
                button("Open release page") {
                    startActivity(
                        Intent(Intent.ACTION_VIEW, Uri.parse(url))
                    )
                },
                matchWidth(top = 8)
            )
        }
    }

    // -------------------------------------------------------------- actions

    private fun currentStatus(): VpnStatus {
        // The service owns status; but if it died without updating
        // (process kill), don't claim blocking is on.
        if (VpnState.status == VpnStatus.ON &&
            !GhostShieldVpnService.isRunning
        ) {
            return VpnStatus.OFF
        }
        return VpnState.status
    }

    private fun startBlocking(testMinutes: Int = 0) {
        requestNotificationPermissionIfNeeded()
        pendingTestMinutes = testMinutes
        val consent = VpnService.prepare(this)
        if (consent != null) {
            startActivityForResult(consent, REQUEST_VPN_CONSENT)
        } else {
            GhostShieldVpnService.start(
                this, userInitiated = true, testMinutes = testMinutes
            )
            pendingTestMinutes = 0
            render()
        }
    }

    private fun pickProfile(profile: Profile) {
        if (profile == store.profile) return
        val apply = {
            store.profile = profile
            store.applyProfileDefaults(profile)
            onFilterConfigChanged()
        }
        val defaults = when (profile) {
            Profile.BALANCED ->
                setOf(Category.ADS, Category.ANALYTICS, Category.SOCIAL)
            Profile.STRICT, Profile.MAXIMUM -> Category.values().toSet()
            Profile.CUSTOM -> store.categoriesEnabled()
        }
        val newlyRisky = (defaults - store.categoriesEnabled())
            .any {
                it == Category.SOCIAL ||
                    it == Category.PHONE_TELEMETRY
            }
        if (profile == Profile.STRICT || profile == Profile.MAXIMUM ||
            newlyRisky
        ) {
            AlertDialog.Builder(this)
                .setTitle("${profile.label} profile")
                .setMessage(
                    profile.blurb + "\n\nThis blocks known " +
                        "social/phone tracking endpoints (main app " +
                        "domains like facebook.com are not blocked). " +
                        "It can break app features that depend on " +
                        "tracking/telemetry endpoints, and it still " +
                        "cannot stop what an app collects inside " +
                        "itself and sends to its own servers. You " +
                        "can allowlist anything that breaks."
                )
                .setPositiveButton("Use ${profile.label}") { _, _ -> apply() }
                .setNegativeButton("Cancel", null)
                .show()
        } else {
            apply()
        }
    }

    private fun toggleCategory(category: Category, on: Boolean) {
        val apply = {
            store.setCategoryEnabled(category, on)
            onFilterConfigChanged()
        }
        if (on && (category == Category.SOCIAL ||
                category == Category.PHONE_TELEMETRY)
        ) {
            AlertDialog.Builder(this)
                .setTitle(category.label)
                .setMessage(
                    category.blurb + "\n\nThis blocks known " +
                        "endpoints only. It may break app features, " +
                        "and it cannot stop in-app collection sent " +
                        "to the app's own servers."
                )
                .setPositiveButton("Turn on") { _, _ -> apply() }
                .setNegativeButton("Cancel") { _, _ -> render() }
                .show()
        } else {
            apply()
        }
    }

    /** Config changed: live-reload the filter and fetch any newly
     *  needed lists in the background. */
    private fun onFilterConfigChanged() {
        checkerEngine = null
        GhostShieldVpnService.reloadIfRunning()
        render()
        val missing = neededFeedIds()
            .filter { !definitions.hasCached(it) }
        if (missing.isNotEmpty()) {
            when (definitions.updateMode) {
                UpdateMode.AUTO -> refreshLists()
                // Manual/Off mean what they say: no surprise fetch.
                else -> {
                    refreshNote = "Your settings need lists that " +
                        "are not downloaded yet. Tap \"Update " +
                        "lists now\" when you are ready — until " +
                        "then the bundled starter set applies."
                    render()
                }
            }
        }
    }

    private fun neededFeedIds(): Set<String> =
        DefinitionsManager.neededFeedIds(
            store.profile, store.categoriesEnabled(),
            store.customCoreFeedIds()
        )

    private fun maybeAutoRefresh() {
        if (definitions.autoRefreshDue()) {
            refreshLists(fromAuto = true)
        }
    }

    private fun refreshLists(fromAuto: Boolean = false) {
        if (refreshing) return
        refreshing = true
        refreshNote = "Updating lists…"
        render()
        val needed = neededFeedIds()
        Thread({
            val statuses = definitions.refresh(needed, fromAuto)
            if (statuses == null) {
                runOnUiThread {
                    refreshing = false
                    refreshNote = "A list update is already running."
                    if (!isDestroyed && !isFinishing) render()
                }
                return@Thread
            }
            checkerEngine = null
            val failed = statuses.filter {
                it.source.id in needed && it.lastError != null
            }
            val note = if (failed.isEmpty()) {
                "Lists updated ${formatTime(System.currentTimeMillis())}."
            } else {
                "Update finished with problems: " + failed.joinToString {
                    "${it.source.name} (${it.lastError})"
                } + ". Previous cached copies kept where available."
            }
            runOnUiThread {
                refreshing = false
                refreshNote = note
                GhostShieldVpnService.reloadIfRunning()
                if (!isDestroyed && !isFinishing) render()
            }
        }, "ghostshield-refresh").apply { isDaemon = true; start() }
    }

    private fun runDomainCheck() {
        val input = checkerInput
        checkerResult = "Checking…"
        render()
        Thread({
            val domain = DefinitionsManager.validatedDomain(input)
            val result = if (domain == null) {
                "\"$input\" is not a valid domain — no lookup done."
            } else {
                val engine = checkerEngine
                    ?: FilterEngine.build(this).also {
                        checkerEngine = it
                    }
                val decision = engine.decide(domain)
                when {
                    decision.allowlisted ->
                        "$domain is on your allowlist — never blocked."
                    decision.blocked ->
                        "$domain would be BLOCKED " +
                            "(matched ${decision.matchedDomain}, " +
                            "${decision.source?.label}, owner: " +
                            "${decision.owner})."
                    else ->
                        "$domain is not in the active lists — it " +
                            "would be allowed. (Absence from a list " +
                            "isn't proof a domain is harmless.)"
                }
            }
            runOnUiThread {
                checkerResult = result
                if (!isDestroyed && !isFinishing) render()
            }
        }, "ghostshield-check").apply { isDaemon = true; start() }
    }

    private fun checkForUpdates() {
        updateCheckNote = "Checking GitHub Releases…"
        updateReleaseUrl = null
        render()
        Thread({
            val result = ReleaseChecker.check()
            runOnUiThread {
                updateCheckNote = result.message
                updateReleaseUrl = result.releaseUrl
                if (!isDestroyed && !isFinishing) render()
            }
        }, "ghostshield-update-check").apply { isDaemon = true; start() }
    }

    private fun exportSettings() {
        AlertDialog.Builder(this)
            .setTitle("Export settings & lists?")
            .setMessage(
                "The export contains your profile, category " +
                    "choices, upstream resolver, allowlist and " +
                    "custom block list (no stats). Anyone you send " +
                    "it to can see those lists."
            )
            .setPositiveButton("Export") { _, _ -> shareExport() }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun shareExport() {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "GhostShield settings export")
            putExtra(Intent.EXTRA_TEXT, store.exportJson())
        }
        startActivity(Intent.createChooser(intent, "Export GhostShield settings"))
    }

    private fun importSettingsDialog() {
        val field = EditText(this).apply {
            hint = "Paste a GhostShield export (JSON)"
            minLines = 4
        }
        AlertDialog.Builder(this)
            .setTitle("Import settings & lists")
            .setMessage(
                "The export is fully validated before anything " +
                    "changes. Stats are not imported."
            )
            .setView(field)
            .setPositiveButton("Import") { _, _ ->
                val error = store.importJson(field.text.toString())
                if (error != null) {
                    toast(error)
                } else {
                    toast("Settings imported.")
                    onFilterConfigChanged()
                }
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun deleteMyDataDialog() {
        AlertDialog.Builder(this)
            .setTitle("Delete my data?")
            .setMessage(
                "Stops blocking and deletes everything GhostShield " +
                    "stores on this phone: settings, allowlist, " +
                    "custom blocks, stats, and downloaded lists. " +
                    "This cannot be undone."
            )
            .setPositiveButton("Delete everything") { _, _ ->
                GhostShieldVpnService.stop(this)
                VpnState.update(VpnStatus.OFF, null)
                store.deleteAll()
                definitions.deleteAll()
                checkerEngine = null
                checkerResult = null
                refreshNote = null
                updateCheckNote = null
                updateReleaseUrl = null
                applyScreenshotProtection()
                toast("All GhostShield data deleted.")
                render()
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    // --------------------------------------------------------------- helpers

    private fun privateDnsMode(): String? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return "off"
        return try {
            Settings.Global.getString(
                contentResolver, "private_dns_mode"
            ) ?: "opportunistic"
        } catch (e: Exception) {
            null
        }
    }

    private fun privateDnsLabel(mode: String?): String = when (mode) {
        "off" -> "Off"
        "opportunistic" -> "Automatic"
        "hostname" -> "On (hostname set)"
        null -> "unknown"
        else -> mode
    }

    private fun openPrivateDnsSettings() {
        val intents = listOf(
            Intent(Settings.ACTION_WIRELESS_SETTINGS),
            Intent(Settings.ACTION_SETTINGS)
        )
        for (intent in intents) {
            try {
                startActivity(intent)
                toast(
                    "Find \"Private DNS\" and set it to Off."
                )
                return
            } catch (e: Exception) {
                // Try the next fallback.
            }
        }
        toast("Open Android Settings → Network → Private DNS → Off.")
    }

    private fun definitionsFreshnessLine(): String {
        val needed = neededFeedIds()
        val statuses = definitions.statuses()
            .filter { it.source.id in needed }
        if (statuses.none { it.lastSuccessMillis > 0 }) {
            return "lists not downloaded yet (bundled starter " +
                "${DefinitionsManager.STARTER_DATE})"
        }
        val oldest = statuses.map { it.lastSuccessMillis }
            .filter { it > 0 }.minOrNull()
        val stale = statuses.filter { it.isStale() }
        return buildString {
            append("lists as of ")
            append(
                if (oldest != null) formatDateTime(oldest) else "never"
            )
            if (stale.isNotEmpty()) {
                append(
                    " · ${stale.size} stale/missing: " +
                        stale.joinToString { it.source.name }
                )
            }
        }
    }

    private fun checklistLine(done: Boolean, label: String): String =
        "${if (done) "✓" else "○"} $label"

    private fun applyScreenshotProtection() {
        if (store.screenshotProtection) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33) {
            try {
                requestPermissions(
                    arrayOf("android.permission.POST_NOTIFICATIONS"),
                    REQUEST_NOTIFICATIONS
                )
            } catch (e: Exception) {
                // Blocking works without it; notification just hides.
            }
        }
    }

    private fun card(parent: LinearLayout): LinearLayout {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = panelDrawable()
            setPadding(dp(16), dp(14), dp(16), dp(14))
        }
        parent.addView(card, matchWidth(top = 12))
        return card
    }

    private fun text(
        value: String,
        size: Float,
        color: Int,
        bold: Boolean = false
    ): TextView = TextView(this).apply {
        // Section headings get a terminal prompt; the words stay
        // plain language. Stats lines (also 16sp bold) start with
        // "[" already and are left alone.
        text = if (bold && size == 16f && !value.startsWith("[")) {
            "> $value"
        } else {
            value
        }
        textSize = size
        setTextColor(color)
        typeface = if (bold) {
            Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
        } else {
            Typeface.MONOSPACE
        }
        if (bold && size >= 22f) {
            // CRT glow on big headers only; body text stays crisp.
            setShadowLayer(12f, 0f, 0f, ACCENT)
        }
        if (bold && size >= 16f &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        ) {
            isAccessibilityHeading = true
        }
        setLineSpacing(0f, 1.15f)
    }

    private fun simpleWatcher(onChange: (String) -> Unit): TextWatcher =
        object : TextWatcher {
            override fun afterTextChanged(s: Editable?) {
                onChange(s?.toString() ?: "")
            }

            override fun beforeTextChanged(
                s: CharSequence?,
                start: Int,
                count: Int,
                after: Int
            ) {
            }

            override fun onTextChanged(
                s: CharSequence?,
                start: Int,
                before: Int,
                count: Int
            ) {
            }
        }

    private fun button(label: String, onClick: () -> Unit): Button =
        Button(this).apply {
            text = label
            isAllCaps = false
            styleTerminalButton(this, primary = false)
            setOnClickListener { onClick() }
        }

    /** Terminal panel: near-black green fill, thin phosphor border,
     *  sharp corners. Purely decorative; layout/padding unchanged. */
    private fun panelDrawable(): GradientDrawable =
        GradientDrawable().apply {
            setColor(SURFACE)
            setStroke(dp(1), BORDER)
            cornerRadius = dp(4).toFloat()
        }

    private fun styleTerminalButton(button: Button, primary: Boolean) {
        button.typeface =
            Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
        button.minHeight = dp(48)
        button.setTextColor(if (primary) BG else ACCENT)
        button.background = GradientDrawable().apply {
            setColor(if (primary) ACCENT else SURFACE)
            setStroke(dp(1), ACCENT)
            cornerRadius = dp(4).toFloat()
        }
    }

    private fun switchRow(
        label: String,
        checked: Boolean,
        onChange: (Boolean) -> Unit
    ): View {
        return LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, dp(6), 0, dp(6))
            addView(
                text(label, 14f, TEXT),
                LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f
                )
            )
            addView(Switch(this@MainActivity).apply {
                contentDescription = label
                isChecked = checked
                setOnCheckedChangeListener { _, isChecked ->
                    onChange(isChecked)
                }
            })
        }
    }

    private fun matchWidth(top: Int = 0): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(top) }

    private fun dp(value: Int): Int =
        (value * resources.displayMetrics.density).toInt()

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }


    /** Reduced-motion respect: animator duration scale 0 = static
     *  binary strip, no ticker. */
    private fun animationsEnabled(): Boolean = try {
        Settings.Global.getFloat(
            contentResolver,
            Settings.Global.ANIMATOR_DURATION_SCALE, 1f
        ) != 0f
    } catch (e: Exception) {
        true
    }

    /** Update Home stats TextViews in place from fresh counters.
     *  Called by renderHome() and by the 2s ticker while resumed.
     *  No view-tree rebuild, so text input, scroll and accessibility
     *  focus are never disturbed. No-op off the Home tab (views are
     *  nulled by render()). */
    private fun updateStatsViews(stats: BlockStats = store.stats()) {
        blockedStatsView?.text =
            "[BLOCKED] ${stats.blockedToday} today · " +
                "${stats.blockedTotal} all time"
        queriesStatsView?.text =
            "[QUERIES] ${stats.queriesToday} DNS queries seen today " +
                "(allowed + blocked)" +
                if (stats.queriesToday == 0 &&
                    currentStatus() == VpnStatus.ON
                ) {
                    " — if this stays 0 while you browse, DNS is " +
                        "bypassing GhostShield (Private DNS or an " +
                        "app's built-in encrypted DNS)."
                } else {
                    ""
                }
        fun fill(view: TextView?, value: String) {
            view ?: return
            view.text = value
            view.visibility =
                if (value.isEmpty()) View.GONE else View.VISIBLE
        }
        fill(
            byOwnerView,
            if (stats.todayByOwner.isEmpty()) "" else
                "Today by company: " + stats.todayByOwner
                    .joinToString(" · ") { "${it.first} ${it.second}" }
        )
        fill(
            bySourceView,
            if (stats.todayBySource.isEmpty()) "" else
                "Today by type: " + stats.todayBySource
                    .joinToString(" · ") { "${it.first} ${it.second}" }
        )
        fill(
            topDomainsView,
            if (stats.topDomains.isEmpty()) "" else
                "Most blocked (all time): " + stats.topDomains.take(5)
                    .joinToString(" · ") { "${it.first} (${it.second})" }
        )
        fill(
            lastBlockedView,
            stats.lastBlockedDomain?.let { domain ->
                "Last blocked: $domain" +
                    if (stats.lastBlockedMillis > 0) {
                        " at ${formatTime(stats.lastBlockedMillis)}"
                    } else {
                        ""
                    }
            } ?: ""
        )
    }

    private fun formatTime(millis: Long): String =
        SimpleDateFormat("h:mm a", Locale.US).format(Date(millis))

    private fun formatDateTime(millis: Long): String =
        SimpleDateFormat("MMM d, h:mm a", Locale.US).format(Date(millis))

    companion object {
        private const val KEY_TAB = "tab"
        private const val STATS_REFRESH_MS = 2_000L
        private const val BINARY_REFRESH_MS = 250L
        private const val REQUEST_VPN_CONSENT = 100
        private const val REQUEST_NOTIFICATIONS = 101
        // Hacker-terminal palette. TEXT/MUTED are bright
        // white-green (not dim phosphor) so body copy passes
        // contrast on the near-black background; ACCENT is the
        // full-blast terminal green for headers/tags/borders.
        private val BG = Color.parseColor("#030703")
        private val SURFACE = Color.parseColor("#0A140B")
        private val TEXT = Color.parseColor("#E6FFE9")
        private val MUTED = Color.parseColor("#A7E8B5")
        private val ACCENT = Color.parseColor("#00FF41")
        private val GOOD = Color.parseColor("#00FF41")
        private val WARN = Color.parseColor("#FFC857")
        private val BORDER = Color.parseColor("#1F7A33")
        private val DIM = Color.parseColor("#2E9E4F")
    }
}

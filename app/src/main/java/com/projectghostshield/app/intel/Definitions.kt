package com.projectghostshield.app.intel

import android.content.Context
import com.projectghostshield.app.Category
import com.projectghostshield.app.Profile
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

/**
 * "Alive" blocklist engine for the slim GhostShield.
 *
 * Privacy contract:
 * - Every fetch is a plain GET of a public file. No device identifiers,
 *   no account, no telemetry, nothing about the user is sent. (The
 *   server necessarily sees the connecting IP address, as with any web
 *   request — disclosed in-app and in the README.)
 * - Domain checks and DNS filtering happen entirely on-device against
 *   the downloaded lists; a queried domain is never sent anywhere by
 *   the checker. (Allowed DNS queries are forwarded to the user's
 *   chosen upstream resolver — that is how DNS works; see README.)
 * - Auto-refresh runs at most once per [AUTO_REFRESH_INTERVAL_MS] on
 *   app open, can be set to manual-only or off, and every source
 *   carries a last-updated stamp + health state. Stale lists are
 *   labeled stale, never silently treated as current.
 * - Only feeds the current profile/categories actually need are
 *   downloaded (HaGeZi Ultimate is several MB; Balanced users never
 *   fetch it).
 *
 * Audit fixes preserved: sanity thresholds reject truncated/poisoned
 * feeds (per-feed minimum + at least half the previous count), writes
 * are atomic (temp file + rename), refresh is single-flight, and a
 * failed refresh keeps the previous cached copy.
 */

enum class UpdateMode(val label: String) {
    AUTO("Auto (on open, max every 6h)"),
    MANUAL("Manual only"),
    OFF("Off (no automatic network; a manual update still fetches)")
}

data class FeedSource(
    val id: String,
    val name: String,
    val url: String,
    val kind: String,
    val attribution: String,
    val format: Format,
    /** Sanity floor: a parse below this is rejected as truncated/poisoned.
     *  Native-tracker lists are legitimately small (hundreds). */
    val minEntries: Int,
    /** Owning company for stats attribution, where the whole list is
     *  one company's endpoints (native lists). Null otherwise. */
    val owner: String? = null
) {
    enum class Format { HOSTS, ADBLOCK, DISCONNECT_JSON }
}

data class FeedStatus(
    val source: FeedSource,
    val lastSuccessMillis: Long,
    val lastAttemptMillis: Long,
    val entryCount: Int,
    val lastError: String?
) {
    fun health(now: Long = System.currentTimeMillis()): String = when {
        lastSuccessMillis == 0L && lastAttemptMillis == 0L -> "never fetched"
        lastSuccessMillis == 0L -> "failed (no cached copy)"
        now - lastSuccessMillis > DefinitionsManager.EXPIRED_AFTER_MS ->
            "EXPIRED — treat as out of date"
        now - lastSuccessMillis > DefinitionsManager.STALE_AFTER_MS -> "stale"
        lastError != null -> "ok (last refresh attempt failed; cache in use)"
        else -> "ok"
    }

    fun isStale(now: Long = System.currentTimeMillis()): Boolean =
        lastSuccessMillis == 0L ||
            now - lastSuccessMillis > DefinitionsManager.STALE_AFTER_MS
}

/** One Disconnect entry: domain -> category + owning company. */
data class DisconnectEntry(
    val domain: String,
    val category: String,
    val company: String
)

class DefinitionsManager(context: Context) {

    private val appContext = context.applicationContext

    private val prefs =
        appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val cacheDir =
        File(appContext.filesDir, "definitions").apply { mkdirs() }

    var updateMode: UpdateMode
        get() = try {
            UpdateMode.valueOf(prefs.getString(KEY_MODE, UpdateMode.AUTO.name)!!)
        } catch (e: Exception) {
            UpdateMode.AUTO
        }
        set(value) = prefs.edit().putString(KEY_MODE, value.name).apply()

    fun statuses(): List<FeedStatus> = SOURCES.map { source ->
        FeedStatus(
            source = source,
            lastSuccessMillis = prefs.getLong("${source.id}.success", 0L),
            lastAttemptMillis = prefs.getLong("${source.id}.attempt", 0L),
            entryCount = prefs.getInt("${source.id}.count", 0),
            lastError = prefs.getString("${source.id}.error", null)
        )
    }

    fun statusOf(feedId: String): FeedStatus? =
        statuses().firstOrNull { it.source.id == feedId }

    /** True if an automatic refresh is due (mode AUTO, interval elapsed). */
    fun autoRefreshDue(now: Long = System.currentTimeMillis()): Boolean {
        if (updateMode != UpdateMode.AUTO) return false
        val last = prefs.getLong(KEY_LAST_AUTO_CHECK, 0L)
        return now - last >= AUTO_REFRESH_INTERVAL_MS
    }

    /**
     * Blocking refresh of the given feeds. Call from a background
     * thread. Single-flight (process-wide): a concurrent call returns
     * null without starting a second download round, so callers never
     * claim a fresh update they did not perform. Only an automatic
     * refresh stamps the auto-check clock; a manual update must not
     * postpone the next automatic one. Individual failures keep the
     * previous cached copy and record the error.
     */
    fun refresh(
        feedIds: Set<String>,
        fromAuto: Boolean = false
    ): List<FeedStatus>? {
        if (!refreshInFlight.compareAndSet(false, true)) {
            return null // another refresh is already running
        }
        try {
            if (fromAuto) {
                prefs.edit()
                    .putLong(KEY_LAST_AUTO_CHECK, System.currentTimeMillis())
                    .apply()
            }
            SOURCES.filter { it.id in feedIds }.forEach { source ->
                val now = System.currentTimeMillis()
                try {
                    val body = fetchText(source.url)
                    val count = when (source.format) {
                        FeedSource.Format.HOSTS,
                        FeedSource.Format.ADBLOCK -> {
                            val domains = parseDomains(body, source.format)
                            checkSanity(source, domains.size)
                            writeAtomically(
                                File(cacheDir, "${source.id}.txt"),
                                domains.joinToString("\n")
                            )
                            domains.size
                        }
                        FeedSource.Format.DISCONNECT_JSON -> {
                            val entries = parseDisconnect(body)
                            checkSanity(source, entries.size)
                            writeAtomically(
                                File(cacheDir, "${source.id}.txt"),
                                entries.joinToString("\n") {
                                    val company = it.company
                                        .replace('\t', ' ')
                                        .replace('\n', ' ')
                                    "${it.category}\t${it.domain}\t$company"
                                }
                            )
                            entries.size
                        }
                    }
                    prefs.edit()
                        .putLong("${source.id}.attempt", now)
                        .putLong("${source.id}.success", now)
                        .putInt("${source.id}.count", count)
                        .remove("${source.id}.error")
                        .apply()
                } catch (e: Exception) {
                    prefs.edit()
                        .putLong("${source.id}.attempt", now)
                        .putString(
                            "${source.id}.error",
                            e.message ?: e.javaClass.simpleName
                        )
                        .apply()
                }
            }
            return statuses()
        } finally {
            refreshInFlight.set(false)
        }
    }

    private fun checkSanity(source: FeedSource, parsed: Int) {
        val previous = prefs.getInt("${source.id}.count", 0)
        require(parsed >= source.minEntries) {
            "rejected: only $parsed entries parsed " +
                "(minimum ${source.minEntries}); keeping cache"
        }
        require(previous == 0 || parsed * 2 >= previous) {
            "rejected: $parsed entries is under half the previous " +
                "$previous; keeping cache"
        }
    }

    private fun writeAtomically(target: File, text: String) {
        val temp = File(cacheDir, target.name + ".tmp")
        temp.writeText(text)
        if (!temp.renameTo(target)) {
            target.writeText(text)
            temp.delete()
        }
    }

    /** Delete-my-data: cached lists, feed state, update mode. */
    fun deleteAll() {
        cacheDir.listFiles()?.forEach { it.delete() }
        // commit(), not apply(): a process kill right after delete
        // must not resurrect the data.
        prefs.edit().clear().commit()
    }

    /** Cached domains for one feed; empty if never downloaded. */
    fun loadFeedDomains(feedId: String): Set<String> {
        val file = File(cacheDir, "$feedId.txt")
        if (!file.exists()) return emptySet()
        return try {
            val domains = HashSet<String>(
                (file.length() / 16).toInt().coerceIn(16, 1 shl 20)
            )
            file.bufferedReader().useLines { lines ->
                for (line in lines) {
                    val domain = line.trim()
                    if (domain.isNotEmpty()) domains += domain
                }
            }
            domains
        } catch (e: Exception) {
            emptySet()
        }
    }

    /** Cached Disconnect entries (category/company per domain). */
    fun loadDisconnectEntries(): List<DisconnectEntry> {
        val file = File(cacheDir, "$DISCONNECT_ID.txt")
        if (!file.exists()) return emptyList()
        return try {
            file.readLines().mapNotNull { line ->
                val parts = line.split('\t')
                if (parts.size == 3) {
                    DisconnectEntry(parts[1], parts[0], parts[2])
                } else {
                    null
                }
            }
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun hasCached(feedId: String): Boolean =
        File(cacheDir, "$feedId.txt").exists()

    // ------------------------------------------------------------------ io

    private fun fetchText(url: String): String {
        val connection = URL(url).openConnection() as HttpURLConnection
        connection.connectTimeout = 15_000
        connection.readTimeout = 30_000
        connection.requestMethod = "GET"
        connection.setRequestProperty("User-Agent", USER_AGENT)
        connection.setRequestProperty("Accept", "text/plain, application/json")
        try {
            val code = connection.responseCode
            // Redirects must stay on the expected host over HTTPS:
            // a compromised/misconfigured endpoint must not silently
            // substitute a different origin's list.
            val finalUrl = connection.url
            if (finalUrl.protocol != "https" ||
                finalUrl.host != "raw.githubusercontent.com"
            ) {
                throw IllegalStateException(
                    "rejected: unexpected redirect to ${finalUrl.host}"
                )
            }
            if (code !in 200..299) throw IllegalStateException("HTTP $code")
            val bytes = connection.inputStream.use { input ->
                val buffer = ByteArray(64 * 1024)
                val out = java.io.ByteArrayOutputStream()
                var total = 0
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    total += read
                    if (total > MAX_DOWNLOAD_BYTES) {
                        throw IllegalStateException(
                            "feed larger than safety cap"
                        )
                    }
                    out.write(buffer, 0, read)
                }
                out.toByteArray()
            }
            return String(bytes, Charsets.UTF_8)
        } finally {
            connection.disconnect()
        }
    }

    private fun parseDomains(
        body: String,
        format: FeedSource.Format
    ): Set<String> {
        val domains = HashSet<String>()
        body.lineSequence().forEach { rawLine ->
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") ||
                line.startsWith("!")
            ) {
                return@forEach
            }
            val domain = when (format) {
                FeedSource.Format.HOSTS -> {
                    val parts = line.split(WHITESPACE)
                    if (parts.size >= 2) parts[1] else null
                }
                FeedSource.Format.ADBLOCK -> {
                    if (line.startsWith("||")) {
                        line.removePrefix("||")
                            .substringBefore('^')
                            .substringBefore('$')
                            .substringBefore('/')
                    } else {
                        null
                    }
                }
                FeedSource.Format.DISCONNECT_JSON -> null
            }?.lowercase()?.trim()?.trimEnd('.')
            if (!domain.isNullOrEmpty() &&
                domain !in IGNORED_HOSTS &&
                isPlausibleFeedDomain(domain)
            ) {
                domains += domain
            }
        }
        return domains
    }

    /**
     * Disconnect services.json structure:
     * { "categories": { "Advertising": [ { "Google": {
     *     "https://www.google.com/": ["doubleclick.net", ...] } } ],
     *   "Analytics": [...], "Social": [...],
     *   "Fingerprinting": [...], ... } }
     * Category and company names are kept verbatim for stats; only the
     * categories GhostShield exposes are retained.
     */
    private fun parseDisconnect(body: String): List<DisconnectEntry> {
        val categories = JSONObject(body).optJSONObject("categories")
            ?: throw IllegalStateException(
                "rejected: no categories object; keeping cache"
            )
        val entries = mutableListOf<DisconnectEntry>()
        val wanted = setOf(
            "Advertising", "Analytics", "Social",
            "Fingerprinting", "FingerprintingInvasive",
            "FingerprintingGeneral"
        )
        for (category in wanted) {
            val companies = categories.optJSONArray(category) ?: continue
            for (i in 0 until companies.length()) {
                val companyObj = companies.optJSONObject(i) ?: continue
                val companyNames = companyObj.keys()
                while (companyNames.hasNext()) {
                    val company = companyNames.next()
                    val sites = companyObj.optJSONObject(company) ?: continue
                    val siteNames = sites.keys()
                    while (siteNames.hasNext()) {
                        val siteUrl = siteNames.next()
                        val domains = sites.optJSONArray(siteUrl)
                            ?: continue
                        val siteHost = siteHostOf(siteUrl)
                        for (j in 0 until domains.length()) {
                            val domain = domains.optString(j)
                                .lowercase().trim().trimEnd('.')
                            if (!isPlausibleFeedDomain(domain)) continue
                            // Disconnect is a browser third-party list:
                            // entries include first-party service apexes
                            // (google.com, facebook.com, gmail.com...).
                            // Suffix-blocking those at DNS level would
                            // break the services themselves, not just
                            // their tracking. Skip entries that are the
                            // company's own site host (or its parent)
                            // and known first-party service apexes.
                            // Dedicated tracker domains (doubleclick.net,
                            // facebook.net, google-analytics.com) are
                            // unaffected, and the DNS-curated core lists
                            // still cover tracker apexes. A user who
                            // wants an apex gone can custom-block it.
                            if (isProtectedServiceDomain(domain)) continue
                            if (siteHost != null &&
                                (domain == siteHost ||
                                    siteHost.endsWith(".$domain"))
                            ) {
                                continue
                            }
                            entries += DisconnectEntry(
                                domain, category, company
                            )
                        }
                    }
                }
            }
        }
        return entries.distinctBy { it.category + "|" + it.domain }
    }

    companion object {
        /** Process-wide single-flight guard for feed refresh. */
        private val refreshInFlight =
            java.util.concurrent.atomic.AtomicBoolean(false)

        const val AUTO_REFRESH_INTERVAL_MS = 6L * 60 * 60 * 1000
        const val STALE_AFTER_MS = 48L * 60 * 60 * 1000
        const val EXPIRED_AFTER_MS = 7L * 24 * 60 * 60 * 1000
        private const val MAX_DOWNLOAD_BYTES = 20 * 1024 * 1024
        private val WHITESPACE = Regex("\\s+")
        private val LABEL_REGEX =
            Regex("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
        private const val PREFS = "ghostshield_definitions"
        private const val KEY_MODE = "update_mode"
        private const val KEY_LAST_AUTO_CHECK = "last_auto_check"
        const val USER_AGENT =
            "GhostShield/0.2.1 (Android tracker/ad blocker; public blocklist update)"

        const val DISCONNECT_ID = "disconnect-services"

        /** Core list per profile — profiles genuinely differ. */
        fun coreFeedIdsFor(
            profile: Profile,
            customFeedIds: Set<String>
        ): Set<String> = when (profile) {
            Profile.BALANCED -> setOf("stevenblack-hosts")
            Profile.STRICT -> setOf("hagezi-pro")
            Profile.MAXIMUM -> setOf("hagezi-ultimate")
            Profile.CUSTOM -> customFeedIds.filter {
                it in CORE_FEED_IDS
            }.toSet().ifEmpty { setOf("stevenblack-hosts") }
        }

        val CORE_FEED_IDS = setOf(
            "stevenblack-hosts", "hagezi-pro", "hagezi-ultimate"
        )

        /** Feeds a category needs downloaded to do its job. */
        fun feedIdsForCategory(
            category: Category,
            profile: Profile
        ): Set<String> = when (category) {
            Category.ADS, Category.ANALYTICS -> setOf(DISCONNECT_ID)
            Category.SOCIAL -> setOf(DISCONNECT_ID, "hagezi-native-tiktok") +
                if (profile == Profile.MAXIMUM) {
                    setOf("hagezi-native-tiktok-extended")
                } else {
                    emptySet()
                }
            Category.PHONE_TELEMETRY -> setOf(
                "hagezi-native-samsung", "hagezi-native-xiaomi",
                "hagezi-native-huawei", "hagezi-native-oppo-realme",
                "hagezi-native-vivo"
            )
        }

        /** Everything the current configuration needs fetched. */
        fun neededFeedIds(
            profile: Profile,
            categories: Set<Category>,
            customFeedIds: Set<String>
        ): Set<String> =
            coreFeedIdsFor(profile, customFeedIds) +
                categories.flatMap { feedIdsForCategory(it, profile) }

        /**
         * Feed URLs verified against upstream repos 2026-12-20
         * (StevenBlack + HaGeZi Pro were already live-verified in the
         * previous build; HaGeZi native/ultimate and Disconnect paths
         * confirmed from upstream documentation the same day).
         * abuse.ch bulk downloads return HTTP 410 without a personal
         * API key, so they remain a documented planned source, not a
         * dead endpoint. CISA KEV was removed with the slimming —
         * it is threat intel, not a blocking list.
         */
        val SOURCES: List<FeedSource> = listOf(
            FeedSource(
                id = "stevenblack-hosts",
                name = "StevenBlack unified hosts (Balanced core)",
                url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
                kind = "Adware/malware/tracker domains",
                attribution = "StevenBlack/hosts, MIT license. " +
                    "https://github.com/StevenBlack/hosts",
                format = FeedSource.Format.HOSTS,
                minEntries = 1000
            ),
            FeedSource(
                id = "hagezi-pro",
                name = "HaGeZi Pro (Strict core)",
                url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
                kind = "Ads/trackers/telemetry/malware domains",
                attribution = "HaGeZi dns-blocklists (see repo for license). " +
                    "https://github.com/hagezi/dns-blocklists",
                format = FeedSource.Format.ADBLOCK,
                minEntries = 1000
            ),
            FeedSource(
                id = "hagezi-ultimate",
                name = "HaGeZi Ultimate (Maximum core)",
                url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/ultimate.txt",
                kind = "Aggressive ads/trackers/telemetry domains",
                attribution = "HaGeZi dns-blocklists (see repo for license). " +
                    "https://github.com/hagezi/dns-blocklists",
                format = FeedSource.Format.ADBLOCK,
                minEntries = 1000
            ),
            FeedSource(
                id = DISCONNECT_ID,
                name = "Disconnect tracker categories (ads/analytics/social/fingerprinting)",
                url = "https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/master/services.json",
                kind = "Categorized trackers with owning company",
                attribution = "Disconnect tracking-protection lists, " +
                    "CC BY-NC-SA 4.0 (non-commercial). " +
                    "https://github.com/disconnectme/disconnect-tracking-protection",
                format = FeedSource.Format.DISCONNECT_JSON,
                minEntries = 1000
            ),
            nativeFeed("samsung", "Samsung", "Samsung"),
            nativeFeed("xiaomi", "Xiaomi", "Xiaomi"),
            nativeFeed("huawei", "Huawei", "Huawei"),
            nativeFeed("oppo-realme", "OPPO/Realme", "OPPO/Realme"),
            nativeFeed("vivo", "Vivo", "Vivo"),
            nativeFeed("tiktok", "TikTok", "TikTok/ByteDance"),
            FeedSource(
                id = "hagezi-native-tiktok-extended",
                name = "HaGeZi native tracker: TikTok (extended, Maximum)",
                url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.tiktok.extended.txt",
                kind = "Extended TikTok/ByteDance telemetry endpoints",
                attribution = "HaGeZi dns-blocklists (see repo for license). " +
                    "https://github.com/hagezi/dns-blocklists",
                format = FeedSource.Format.ADBLOCK,
                minEntries = 20,
                owner = "TikTok/ByteDance"
            )
        )

        private fun nativeFeed(
            slug: String,
            display: String,
            owner: String
        ) = FeedSource(
            id = "hagezi-native-$slug",
            name = "HaGeZi native tracker: $display",
            url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/native.$slug.txt",
            kind = "Built-in $display telemetry/tracking endpoints",
            attribution = "HaGeZi dns-blocklists (see repo for license). " +
                "https://github.com/hagezi/dns-blocklists",
            format = FeedSource.Format.ADBLOCK,
            minEntries = 20,
            owner = owner
        )

        private val IGNORED_HOSTS = setOf(
            "localhost", "localhost.localdomain", "local", "broadcasthost",
            "ip6-localhost", "ip6-loopback", "0.0.0.0"
        )

        const val STARTER_DATE = "bundled 2026-12-20"

        /**
         * Tiny bundled starter set so blocking does something honest
         * before the first successful download. Well-known advertising /
         * tracking endpoints only; labeled with its build date in the UI
         * and replaced by the real feeds once fetched. Carried over
         * from the previous build (same date stamp).
         */
        val STARTER_DOMAINS: Set<String> = setOf(
            "doubleclick.net", "googlesyndication.com", "googleadservices.com",
            "google-analytics.com", "googletagmanager.com", "adservice.google.com",
            "connect.facebook.net", "pixel.facebook.com",
            "ads.twitter.com", "analytics.twitter.com", "ads.linkedin.com",
            "snap.licdn.com", "ads.yahoo.com", "analytics.yahoo.com",
            "amazon-adsystem.com", "adsystem.amazon.com", "scorecardresearch.com",
            "quantserve.com", "chartbeat.com", "mixpanel.com", "segment.io",
            "amplitude.com", "hotjar.com", "fullstory.com", "mouseflow.com",
            "criteo.com", "taboola.com", "outbrain.com", "adnxs.com",
            "rubiconproject.com", "pubmatic.com", "openx.net", "casalemedia.com",
            "moatads.com", "adsrvr.org", "bidswitch.net", "smartadserver.com"
        )

        /**
         * First-party service apexes that must never be suffix-blocked
         * from a category list: blocking them breaks the service/app
         * itself (all subdomains), which is not "blocking tracking
         * endpoints" and not what the category toggles promise.
         * Verified present in Disconnect's wanted categories
         * 2026-12-20 (facebook.com/tiktok.com/snapchat.com/x.com/
         * linkedin.com/gmail.com in Social; google.com/youtube.com/
         * amazon.com/instagram.com/microsoft.com/bing.com/adobe.com/
         * ebay.com in Advertising; facebook.com again in
         * FingerprintingGeneral). Applied at parse time AND when the
         * engine loads a cached list, so a cache written by an older
         * version cannot break apps either. Core DNS lists and the
         * user's own custom blocks are not filtered by this.
         */
        private val PROTECTED_SERVICE_DOMAINS = setOf(
            "facebook.com", "facebook.de", "facebook.fr", "fb.com",
            "instagram.com", "tiktok.com", "snapchat.com",
            "twitter.com", "twitter.jp", "x.com", "linkedin.com",
            "gmail.com", "googlemail.com", "youtube.com", "bing.com",
            "google.com", "amazon.com", "microsoft.com", "adobe.com",
            "ebay.com", "vk.com", "vkontakte.ru", "mail.ru",
            "userapi.com", "digg.com", "causes.com", "stumbleupon.com",
            "stumble-upon.com", "lockerz.com", "friendfeed.com",
            "mail.yahoo.com", "login.yahoo.com", "calendar.yahoo.com",
            "edit.yahoo.com", "my.yahoo.com", "developers.google.com",
            "voice.google.com", "smartlock.google.com"
        )

        fun isProtectedServiceDomain(domain: String): Boolean {
            if (domain in PROTECTED_SERVICE_DOMAINS) return true
            // Google/Amazon country apexes (google.com.af, amazon.co.uk
            // style entries in Disconnect's Advertising list).
            val labels = domain.split('.')
            return labels.size <= 3 &&
                (labels.first() == "google" || labels.first() == "amazon")
        }

        /** Host part of a Disconnect site URL key, or null. */
        private fun siteHostOf(siteUrl: String): String? {
            val host = siteUrl.substringAfter("://", siteUrl)
                .substringBefore('/').substringBefore(':')
                .lowercase().trim().trimEnd('.')
            return host.ifEmpty { null }
        }

        /**
         * Cheap plausibility gate for feed entries: real label syntax,
         * no wildcards/paths/spaces, no IP literals, no public-suffix
         * lookalikes (co.uk) whose suffix match would block a whole
         * registry subtree. Underscores are allowed (some tracker
         * hosts use them).
         */
        fun isPlausibleFeedDomain(domain: String): Boolean {
            if (domain.length !in 4..253 || !domain.contains('.')) {
                return false
            }
            val labels = domain.split('.')
            if (labels.size < 2) return false
            if (labels.any {
                    it.isEmpty() || it.length > 63 ||
                        it.first() == '-' || it.last() == '-' ||
                        !it.all { c ->
                            c in 'a'..'z' || c in '0'..'9' ||
                                c == '-' || c == '_'
                        }
                }
            ) {
                return false
            }
            val tld = labels.last()
            if (tld.length < 2 || tld.all { it.isDigit() }) return false
            if (labels.size == 2 && tld.length == 2 &&
                labels.first() in PUBLIC_SUFFIX_HEADS
            ) {
                return false
            }
            return true
        }

        private val PUBLIC_SUFFIX_HEADS = setOf(
            "co", "com", "org", "net", "ac", "gov", "edu", "sch", "nhs",
            "police", "mod", "me", "ltd", "plc", "mil"
        )

        fun normalizeDomain(input: String): String {
            var value = input.trim().lowercase()
            value = value.substringAfter("://", value)
            value = value.substringBefore('/')
            value = value.substringBefore('?')
            value = value.substringBefore('#')
            value = value.substringAfter('@', value)
            value = value.substringBefore(':')
            return value.trimEnd('.')
        }

        /**
         * Normalizes and validates a domain, converting IDN labels to
         * punycode (java.net.IDN). Returns null for anything that is
         * not a plausible domain.
         */
        fun validatedDomain(input: String): String? {
            val raw = normalizeDomain(input)
            if (raw.isEmpty() || raw.length > 253 || raw.contains(' ') ||
                raw.contains('_')
            ) {
                return null
            }
            val ascii = try {
                java.net.IDN.toASCII(raw, java.net.IDN.ALLOW_UNASSIGNED)
            } catch (e: Exception) {
                return null
            }.lowercase()
            val labels = ascii.split('.')
            if (labels.size < 2) return null
            if (labels.any { !LABEL_REGEX.matches(it) }) return null
            val tld = labels.last()
            if (tld.length < 2 || tld.all { it.isDigit() }) return null
            if (!tld.startsWith("xn--") && !tld.all { it.isLetter() }) {
                return null
            }
            return ascii
        }

        /** "a.b.example.com" -> [a.b.example.com, b.example.com, example.com] */
        fun domainSuffixes(domain: String): List<String> {
            val labels = domain.split('.').filter { it.isNotEmpty() }
            if (labels.size < 2) return listOf(domain)
            return (0 until labels.size - 1).map { i ->
                labels.drop(i).joinToString(".")
            }
        }
    }
}

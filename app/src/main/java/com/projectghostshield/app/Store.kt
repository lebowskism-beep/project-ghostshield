package com.projectghostshield.app

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * All local state for the blocker: settings, allowlist, custom blocks,
 * category toggles, and real block counters. Everything stays on the
 * device in MODE_PRIVATE preferences; allowBackup is false.
 *
 * Stats honesty: counters increment only when the VPN service actually
 * blocks a query. Top-domain and per-owner maps are capped so storage
 * cannot grow without bound. "Today" rolls over by local date; the
 * all-time total never resets except via delete-my-data.
 */
class Store(context: Context) {

    private val prefs = context.applicationContext
        .getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    // ------------------------------------------------------------ settings

    var profile: Profile
        get() = enumOr(KEY_PROFILE, Profile.BALANCED)
        set(value) = prefs.edit().putString(KEY_PROFILE, value.name).apply()

    /** Picking a profile resets categories to that profile's defaults;
     *  toggles afterwards override. Custom keeps current toggles. */
    fun applyProfileDefaults(profile: Profile) {
        val defaults = when (profile) {
            Profile.BALANCED -> setOf(Category.ADS, Category.ANALYTICS, Category.SOCIAL)
            Profile.STRICT, Profile.MAXIMUM -> Category.values().toSet()
            Profile.CUSTOM -> categoriesEnabled()
        }
        setCategoriesEnabled(defaults)
    }

    fun categoriesEnabled(): Set<Category> {
        val raw = prefs.getString(KEY_CATEGORIES, null)
            ?: return setOf(Category.ADS, Category.ANALYTICS, Category.SOCIAL)
        return raw.split(',').mapNotNull { name ->
            try { Category.valueOf(name) } catch (e: Exception) { null }
        }.toSet()
    }

    fun setCategoriesEnabled(categories: Set<Category>) {
        prefs.edit()
            .putString(KEY_CATEGORIES, categories.joinToString(",") { it.name })
            .apply()
    }

    fun setCategoryEnabled(category: Category, enabled: Boolean) {
        val current = categoriesEnabled().toMutableSet()
        if (enabled) current += category else current -= category
        setCategoriesEnabled(current)
    }

    /** Core feed ids chosen under the Custom profile. */
    fun customCoreFeedIds(): Set<String> {
        val raw = prefs.getString(KEY_CUSTOM_FEEDS, null)
            ?: return setOf("stevenblack-hosts")
        return raw.split(',').filter { it.isNotBlank() }.toSet()
    }

    fun setCustomCoreFeedIds(ids: Set<String>) {
        prefs.edit().putString(KEY_CUSTOM_FEEDS, ids.joinToString(",")).apply()
    }

    var upstream: Upstream
        get() = enumOr(KEY_UPSTREAM, Upstream.SYSTEM)
        set(value) = prefs.edit().putString(KEY_UPSTREAM, value.name).apply()

    /** FLAG_SECURE default ON (audit decision); user can turn it off. */
    var screenshotProtection: Boolean
        get() = prefs.getBoolean(KEY_FLAG_SECURE, true)
        set(value) = prefs.edit().putBoolean(KEY_FLAG_SECURE, value).apply()

    /** Remembered intent for boot restart: only restart if the user
     *  left blocking on. Set by the service, cleared on user stop. */
    var wasBlocking: Boolean
        get() = prefs.getBoolean(KEY_WAS_BLOCKING, false)
        // commit(): boot restart intent must survive an abrupt kill.
        set(value) {
            prefs.edit().putBoolean(KEY_WAS_BLOCKING, value).commit()
        }

    var lastStatusNote: String?
        get() = prefs.getString(KEY_STATUS_NOTE, null)
        set(value) = prefs.edit().putString(KEY_STATUS_NOTE, value).apply()

    // ------------------------------------------------ automated recovery

    /** Automated recovery (watchdog / crash-loop safe mode / spike
     *  fallback). Default ON — Andrew's rule is that GhostShield
     *  gets out of the way by itself rather than breaking apps.
     *  Turning it off disables the guards, never the off switch. */
    var automatedRecoveryEnabled: Boolean
        get() = prefs.getBoolean(KEY_AUTO_RECOVERY, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_RECOVERY, value).apply()

    /** Crash-loop safe mode: blocking stays off across reboots and
     *  app launches until the user explicitly re-enables it. */
    var safeMode: Boolean
        get() = prefs.getBoolean(KEY_SAFE_MODE, false)
        set(value) {
            // commit(): safe mode must survive an abrupt kill.
            prefs.edit().putBoolean(KEY_SAFE_MODE, value).commit()
        }

    /** Session marker for crash detection: set (committed) when the
     *  VPN session starts, cleared on every clean stop. Still set in
     *  a fresh process = previous session ended abnormally. */
    var sessionRunning: Boolean
        get() = prefs.getBoolean(KEY_SESSION_RUNNING, false)
        set(value) {
            prefs.edit().putBoolean(KEY_SESSION_RUNNING, value).commit()
        }

    fun crashTimestamps(): List<Long> {
        val raw = prefs.getString(KEY_CRASH_TIMES, null) ?: return emptyList()
        return raw.split(',').mapNotNull { it.toLongOrNull() }
    }

    fun recordCrash(now: Long): List<Long> {
        val pruned = CrashLoop.prune(crashTimestamps() + now, now)
        prefs.edit()
            .putString(KEY_CRASH_TIMES, pruned.joinToString(","))
            .commit()
        return pruned
    }

    fun clearCrashHistory() {
        prefs.edit().remove(KEY_CRASH_TIMES).commit()
    }

    /** True once the user has ever turned blocking on; drives the
     *  first-run test-mode suggestion on Home. */
    var hasEverEnabledBlocking: Boolean
        get() = prefs.getBoolean(KEY_EVER_ENABLED, false)
        set(value) = prefs.edit().putBoolean(KEY_EVER_ENABLED, value).apply()

    fun logRecoveryEvent(event: RecoveryEvent) {
        val events = (recoveryEvents() + event)
            .takeLast(MAX_RECOVERY_EVENTS)
        val array = JSONArray()
        for (e in events) {
            array.put(
                JSONObject()
                    .put("type", e.type.name)
                    .put("at", e.atMillis)
                    .put("detail", e.detail)
            )
        }
        prefs.edit().putString(KEY_RECOVERY_LOG, array.toString()).apply()
    }

    /** Oldest first. Corrupt entries are skipped, never fatal. */
    fun recoveryEvents(): List<RecoveryEvent> {
        val raw = prefs.getString(KEY_RECOVERY_LOG, null)
            ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            (0 until array.length()).mapNotNull { i ->
                val obj = array.optJSONObject(i) ?: return@mapNotNull null
                val type = try {
                    RecoveryEventType.valueOf(obj.optString("type"))
                } catch (e: Exception) {
                    return@mapNotNull null
                }
                RecoveryEvent(
                    type,
                    obj.optLong("at", 0L),
                    obj.optString("detail")
                )
            }
        } catch (e: Exception) {
            emptyList()
        }
    }

    fun lastRecoveryEvent(): RecoveryEvent? = recoveryEvents().lastOrNull()

    /** Recently blocked distinct domains, newest first, for the
     *  "something broke?" quick-allowlist on Home. Capped small. */
    fun recentBlockedDomains(): List<String> =
        stringList(KEY_RECENT_BLOCKED)

    private fun noteRecentBlocked(domain: String) {
        val current = (listOf(domain) +
            stringList(KEY_RECENT_BLOCKED).filter { it != domain })
            .take(MAX_RECENT_BLOCKED)
        prefs.edit()
            .putString(KEY_RECENT_BLOCKED, JSONArray(current).toString())
            .apply()
    }

    fun clearCustomBlocks() {
        prefs.edit().remove(KEY_CUSTOM_BLOCKS).apply()
    }

    // ------------------------------------------------- allow / custom lists

    fun allowlist(): List<String> = stringList(KEY_ALLOWLIST)
    fun customBlocks(): List<String> = stringList(KEY_CUSTOM_BLOCKS)

    /** Returns normalized domain added, or null if invalid/duplicate. */
    fun addToAllowlist(input: String): String? =
        addDomain(KEY_ALLOWLIST, input)

    fun addToCustomBlocks(input: String): String? =
        addDomain(KEY_CUSTOM_BLOCKS, input)

    fun removeFromAllowlist(domain: String) = removeDomain(KEY_ALLOWLIST, domain)
    fun removeFromCustomBlocks(domain: String) =
        removeDomain(KEY_CUSTOM_BLOCKS, domain)

    private fun addDomain(key: String, input: String): String? {
        val domain = com.projectghostshield.app.intel.DefinitionsManager
            .validatedDomain(input) ?: return null
        val current = stringList(key)
        if (domain in current || current.size >= MAX_LIST_ENTRIES) {
            return null
        }
        prefs.edit().putString(
            key, JSONArray(current + domain).toString()
        ).apply()
        return domain
    }

    private fun removeDomain(key: String, domain: String) {
        val current = stringList(key).filter { it != domain }
        prefs.edit().putString(key, JSONArray(current).toString()).apply()
    }

    private fun stringList(key: String): List<String> {
        val raw = prefs.getString(key, null) ?: return emptyList()
        return try {
            val array = JSONArray(raw)
            (0 until array.length()).map { array.getString(it) }
        } catch (e: Exception) {
            emptyList()
        }
    }

    // --------------------------------------------------------------- stats

    /**
     * Record one real block. Called on the VPN read thread for every
     * blocked query, so it must be cheap: counters live in a
     * process-wide in-memory cache (guarded by one lock — per-instance
     * @Synchronized was useless since callers create fresh Store
     * objects) and are flushed to preferences at most every
     * [FLUSH_INTERVAL_MS] or [FLUSH_EVERY_BLOCKS] blocks. The previous
     * implementation parsed and re-serialized three JSON maps on every
     * block, serializing all DNS behind JSON churn. A process kill can
     * lose the last few counts — acceptable for counters, never
     * affects blocking itself.
     */
    fun recordBlock(domain: String, source: BlockSource, owner: String) {
        synchronized(STATS_LOCK) {
            ensureStatsLoaded()
            rollDayIfNeeded()
            todayCount++
            totalCount++
            if (domain != lastBlockedDomain) noteRecentBlocked(domain)
            lastBlockedDomain = domain
            lastBlockedMillis = System.currentTimeMillis()
            bump(topDomains, domain, MAX_TOP_ENTRIES)
            bump(todayOwners, owner, MAX_OWNERS)
            bump(todaySources, source.label, BlockSource.values().size)
            dirtyBlocks++
            if (dirtyBlocks >= FLUSH_EVERY_BLOCKS ||
                System.currentTimeMillis() - lastFlushMillis >=
                FLUSH_INTERVAL_MS
            ) {
                flushStatsLocked()
            }
        }
    }

    /** Count one DNS query handled by the filter (allowed or
     *  blocked). Cheap like recordBlock: in-memory, flushed with the
     *  other counters at most every [FLUSH_INTERVAL_MS]. Lets the UI
     *  show honestly whether DNS traffic is actually flowing through
     *  GhostShield or bypassing it (Private DNS / in-app DoH). */
    fun recordQuery() {
        synchronized(STATS_LOCK) {
            ensureStatsLoaded()
            rollDayIfNeeded()
            queriesTodayCount++
            dirtyQueries++
            if (System.currentTimeMillis() - lastFlushMillis >=
                FLUSH_INTERVAL_MS
            ) {
                flushStatsLocked()
            }
        }
    }

    fun stats(): BlockStats = synchronized(STATS_LOCK) {
        ensureStatsLoaded()
        rollDayIfNeeded()
        BlockStats(
            blockedToday = todayCount,
            queriesToday = queriesTodayCount,
            blockedTotal = totalCount,
            topDomains = topDomains.entries
                .sortedByDescending { it.value }
                .take(10).map { it.key to it.value },
            todayByOwner = todayOwners.entries
                .sortedByDescending { it.value }
                .map { it.key to it.value },
            todayBySource = todaySources.entries
                .sortedByDescending { it.value }
                .map { it.key to it.value },
            lastBlockedDomain = lastBlockedDomain,
            lastBlockedMillis = lastBlockedMillis
        )
    }

    /** Persist any pending counters now (service stop, delete). */
    fun flushStats() {
        synchronized(STATS_LOCK) {
            if (statsLoaded && (dirtyBlocks > 0 || dirtyQueries > 0)) flushStatsLocked()
        }
    }

    private fun ensureStatsLoaded() {
        if (statsLoaded) return
        statsDay = prefs.getString(KEY_STATS_DAY, null)
        todayCount = prefs.getInt(KEY_TODAY_COUNT, 0)
        queriesTodayCount = prefs.getInt(KEY_QUERIES_TODAY, 0)
        totalCount = prefs.getInt(KEY_TOTAL_COUNT, 0)
        topDomains = readMap(KEY_TOP_DOMAINS).toMutableMap()
        todayOwners = readMap(KEY_TODAY_OWNERS).toMutableMap()
        todaySources = readMap(KEY_TODAY_SOURCES).toMutableMap()
        lastBlockedDomain = prefs.getString(KEY_LAST_DOMAIN, null)
        lastBlockedMillis = prefs.getLong(KEY_LAST_MILLIS, 0L)
        statsLoaded = true
    }

    private fun rollDayIfNeeded() {
        val today = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
        if (statsDay != today) {
            statsDay = today
            todayCount = 0
            queriesTodayCount = 0
            todayOwners.clear()
            todaySources.clear()
            dirtyBlocks++
            flushStatsLocked()
        }
    }

    private fun flushStatsLocked() {
        prefs.edit()
            .putString(KEY_STATS_DAY, statsDay)
            .putInt(KEY_TODAY_COUNT, todayCount)
            .putInt(KEY_QUERIES_TODAY, queriesTodayCount)
            .putInt(KEY_TOTAL_COUNT, totalCount)
            .putString(KEY_LAST_DOMAIN, lastBlockedDomain)
            .putLong(KEY_LAST_MILLIS, lastBlockedMillis)
            .putString(
                KEY_TOP_DOMAINS,
                JSONObject(topDomains as Map<*, *>).toString()
            )
            .putString(
                KEY_TODAY_OWNERS,
                JSONObject(todayOwners as Map<*, *>).toString()
            )
            .putString(
                KEY_TODAY_SOURCES,
                JSONObject(todaySources as Map<*, *>).toString()
            )
            .apply()
        dirtyBlocks = 0
        dirtyQueries = 0
        lastFlushMillis = System.currentTimeMillis()
    }

    private fun readMap(key: String): Map<String, Int> {
        val raw = prefs.getString(key, null) ?: return emptyMap()
        return try {
            val json = JSONObject(raw)
            json.keys().asSequence().associateWith { json.getInt(it) }
        } catch (e: Exception) {
            emptyMap()
        }
    }

    /** Increment [entry]; evict smallest entries beyond [cap] (never
     *  the entry just bumped, so new domains can enter the table). */
    private fun bump(
        map: MutableMap<String, Int>,
        entry: String,
        cap: Int
    ) {
        map[entry] = (map[entry] ?: 0) + 1
        while (map.size > cap) {
            val victim = map.entries
                .filter { it.key != entry }
                .minByOrNull { it.value } ?: break
            map.remove(victim.key)
        }
    }

    // ------------------------------------------------------ export / import

    /** Settings + lists as JSON text for the share sheet. No stats,
     *  no counters — only what the user configured. */
    fun exportJson(): String {
        val json = JSONObject()
        json.put("app", "GhostShield")
        json.put("exportVersion", 1)
        json.put("profile", profile.name)
        json.put(
            "categories",
            JSONArray(categoriesEnabled().map { it.name })
        )
        json.put("customCoreFeedIds", JSONArray(customCoreFeedIds().toList()))
        json.put("upstream", upstream.name)
        json.put("allowlist", JSONArray(allowlist()))
        json.put("customBlocks", JSONArray(customBlocks()))
        return json.toString(2)
    }

    /**
     * Validate-then-apply import (audit lesson: never wipe before
     * validating). Returns an error message, or null on success.
     * Nothing is changed unless the whole document parses and every
     * domain validates.
     */
    fun importJson(text: String): String? {
        if (text.length > MAX_IMPORT_CHARS) {
            return "Import is too large — nothing was changed."
        }
        val json = try {
            JSONObject(text)
        } catch (e: Exception) {
            return "Not valid JSON — nothing was changed."
        }
        if (json.has("exportVersion") &&
            json.optInt("exportVersion", -1) != 1
        ) {
            return "Unsupported export version — nothing was changed."
        }
        if (json.optString("app") != "GhostShield") {
            return "This does not look like a GhostShield export — " +
                "nothing was changed."
        }
        val newProfile = try {
            Profile.valueOf(json.optString("profile"))
        } catch (e: Exception) {
            return "Unknown profile in export — nothing was changed."
        }
        val newUpstream = try {
            Upstream.valueOf(json.optString("upstream", Upstream.SYSTEM.name))
        } catch (e: Exception) {
            return "Unknown upstream resolver — nothing was changed."
        }
        fun domains(key: String): List<String>? {
            // A missing list must not silently wipe the user's list.
            val array = json.optJSONArray(key) ?: return null
            if (array.length() > MAX_LIST_ENTRIES) return null
            val out = mutableListOf<String>()
            for (i in 0 until array.length()) {
                val validated = com.projectghostshield.app.intel
                    .DefinitionsManager.validatedDomain(array.optString(i))
                    ?: return null
                if (validated !in out) out += validated
            }
            return out
        }
        val newAllow = domains("allowlist")
            ?: return "Allowlist is missing, too large, or contains " +
                "an invalid domain — nothing changed."
        val newCustom = domains("customBlocks")
            ?: return "Custom block list is missing, too large, or " +
                "contains an invalid domain — nothing changed."
        val categoryArray = json.optJSONArray("categories")
            ?: return "Export is missing its categories — nothing changed."
        val newCategories = mutableSetOf<Category>()
        run {
            for (i in 0 until categoryArray.length()) {
                try {
                    newCategories += Category.valueOf(categoryArray.getString(i))
                } catch (e: Exception) {
                    return "Unknown category in export — nothing was changed."
                }
            }
        }
        val feedArray = json.optJSONArray("customCoreFeedIds")
            ?: return "Export is missing its core list choices — " +
                "nothing changed."
        val newFeeds = mutableSetOf<String>()
        for (i in 0 until feedArray.length()) {
            val feedId = feedArray.optString(i)
            if (feedId !in com.projectghostshield.app.intel
                    .DefinitionsManager.CORE_FEED_IDS
            ) {
                return "Unknown core list in export — nothing changed."
            }
            newFeeds += feedId
        }
        // All validation passed — apply in one edit.
        prefs.edit()
            .putString(KEY_PROFILE, newProfile.name)
            .putString(KEY_UPSTREAM, newUpstream.name)
            .putString(
                KEY_CATEGORIES,
                newCategories.joinToString(",") { it.name }
            )
            .putString(KEY_CUSTOM_FEEDS, newFeeds.joinToString(","))
            .putString(KEY_ALLOWLIST, JSONArray(newAllow).toString())
            .putString(KEY_CUSTOM_BLOCKS, JSONArray(newCustom).toString())
            .apply()
        return null
    }

    /** Delete-my-data: every preference this app owns. Definitions
     *  cache is cleared separately by DefinitionsManager.deleteAll(). */
    fun deleteAll() {
        synchronized(STATS_LOCK) {
            statsLoaded = false
            statsDay = null
            todayCount = 0
            queriesTodayCount = 0
            totalCount = 0
            topDomains = mutableMapOf()
            todayOwners = mutableMapOf()
            todaySources = mutableMapOf()
            lastBlockedDomain = null
            lastBlockedMillis = 0L
            dirtyBlocks = 0
            dirtyQueries = 0
            // commit(), not apply(): deletion must survive a kill.
            prefs.edit().clear().commit()
        }
    }

    private inline fun <reified T : Enum<T>> enumOr(key: String, fallback: T): T =
        try {
            enumValueOf<T>(prefs.getString(key, fallback.name)!!)
        } catch (e: Exception) {
            fallback
        }

    companion object {
        private const val PREFS = "ghostshield_blocker"
        private const val KEY_PROFILE = "profile"
        private const val KEY_CATEGORIES = "categories"
        private const val KEY_CUSTOM_FEEDS = "custom_core_feeds"
        private const val KEY_UPSTREAM = "upstream"
        private const val KEY_FLAG_SECURE = "flag_secure"
        private const val KEY_WAS_BLOCKING = "was_blocking"
        private const val KEY_STATUS_NOTE = "status_note"
        private const val KEY_ALLOWLIST = "allowlist"
        private const val KEY_CUSTOM_BLOCKS = "custom_blocks"
        private const val KEY_STATS_DAY = "stats_day"
        private const val KEY_TODAY_COUNT = "blocked_today"
        private const val KEY_QUERIES_TODAY = "queries_today"
        private const val KEY_TOTAL_COUNT = "blocked_total"
        private const val KEY_TOP_DOMAINS = "top_domains"
        private const val KEY_TODAY_OWNERS = "today_owners"
        private const val KEY_TODAY_SOURCES = "today_sources"
        private const val KEY_LAST_DOMAIN = "last_blocked_domain"
        private const val KEY_LAST_MILLIS = "last_blocked_millis"
        private const val KEY_AUTO_RECOVERY = "automated_recovery"
        private const val KEY_SAFE_MODE = "safe_mode"
        private const val KEY_SESSION_RUNNING = "session_running"
        private const val KEY_CRASH_TIMES = "crash_timestamps"
        private const val KEY_EVER_ENABLED = "ever_enabled_blocking"
        private const val KEY_RECOVERY_LOG = "recovery_log"
        private const val KEY_RECENT_BLOCKED = "recent_blocked"
        private const val MAX_RECOVERY_EVENTS = 20
        private const val MAX_RECENT_BLOCKED = 10
        private const val MAX_TOP_ENTRIES = 200
        private const val MAX_OWNERS = 50
        private const val MAX_LIST_ENTRIES = 5000
        private const val MAX_IMPORT_CHARS = 1_000_000
        private const val FLUSH_INTERVAL_MS = 2_000L
        private const val FLUSH_EVERY_BLOCKS = 50

        // Process-wide stats cache (see recordBlock).
        private val STATS_LOCK = Any()
        private var statsLoaded = false
        private var statsDay: String? = null
        private var todayCount = 0
        private var queriesTodayCount = 0
        private var totalCount = 0
        private var topDomains = mutableMapOf<String, Int>()
        private var todayOwners = mutableMapOf<String, Int>()
        private var todaySources = mutableMapOf<String, Int>()
        private var lastBlockedDomain: String? = null
        private var lastBlockedMillis = 0L
        private var dirtyBlocks = 0
        private var dirtyQueries = 0
        private var lastFlushMillis = 0L
    }
}

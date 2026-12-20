package com.projectghostshield.app

import android.content.Context
import com.projectghostshield.app.intel.DefinitionsManager

/**
 * The in-memory filter set the VPN consults for every DNS query.
 * Immutable once built; configuration changes build a fresh engine
 * and swap it in atomically (see GhostShieldVpnService.reload), so a
 * profile/category/allowlist change takes effect live without
 * restarting the VPN.
 *
 * Decision order (first match wins):
 * 1. Allowlist — always wins, including over custom blocks.
 * 2. User custom block list.
 * 3. Enabled categories (Disconnect ads/analytics/social/fingerprinting,
 *    HaGeZi native social/phone-telemetry lists) — checked before the
 *    core list so stats can attribute the block to a category/company.
 * 4. Core list for the profile (StevenBlack / HaGeZi Pro / Ultimate),
 *    or the bundled starter set if nothing has downloaded yet.
 *
 * Matching is by domain suffix: listing "doubleclick.net" also blocks
 * "ads.doubleclick.net". Owner attribution comes from Disconnect
 * company data or the native list's company; anything else is "Other"
 * — never guessed from the domain name.
 */
class FilterEngine private constructor(
    private val allowlist: Set<String>,
    private val customBlocks: Set<String>,
    /** Category-attributed domains: domain -> (source, owner). */
    private val categoryDomains: Map<String, Pair<BlockSource, String>>,
    private val coreDomains: Set<String>,
    /** Human-readable description of what is loaded, for the UI. */
    val summary: String,
    /** domain -> company, from Disconnect + native lists (all of them,
     *  regardless of toggles). decide() passes the matched suffix. */
    private val ownerIndex: Map<String, String>
) {

    fun decide(qname: String): BlockDecision {
        val domain = qname.lowercase().trimEnd('.')
        val suffixes = DefinitionsManager.domainSuffixes(domain)

        suffixes.firstOrNull { it in allowlist }?.let {
            return BlockDecision(
                blocked = false, matchedDomain = it, allowlisted = true
            )
        }
        suffixes.firstOrNull { it in customBlocks }?.let {
            return BlockDecision(
                blocked = true, matchedDomain = it,
                source = BlockSource.CUSTOM, owner = "Other"
            )
        }
        for (suffix in suffixes) {
            categoryDomains[suffix]?.let { (source, owner) ->
                return BlockDecision(
                    blocked = true, matchedDomain = suffix,
                    source = source, owner = owner
                )
            }
        }
        suffixes.firstOrNull { it in coreDomains }?.let {
            return BlockDecision(
                blocked = true, matchedDomain = it,
                source = BlockSource.CORE, owner = ownerForCore(it)
            )
        }
        return BlockDecision(blocked = false)
    }

    /**
     * Owner lookup for core-list hits: the Disconnect map is kept for
     * attribution even for categories that are toggled off, because
     * "who owns this blocked domain" is a fact about the domain, not
     * about which toggle caught it.
     */
    private fun ownerForCore(domain: String): String =
        ownerIndex[domain] ?: "Other"

    companion object {
        /**
         * Build from current settings + cached feeds. Reads files —
         * call off the UI thread. Missing feeds simply contribute
         * nothing (the UI shows their health); if no core feed is
         * cached yet, the date-labeled bundled starter set is used so
         * blocking is never silently empty.
         */
        fun build(context: Context): FilterEngine {
            val store = Store(context)
            val definitions = DefinitionsManager(context)
            val profile = store.profile
            val categories = store.categoriesEnabled()

            val coreFeedIds = DefinitionsManager.coreFeedIdsFor(
                profile, store.customCoreFeedIds()
            )
            val core = HashSet<String>()
            val loadedCoreNames = mutableListOf<String>()
            for (feedId in coreFeedIds) {
                val domains = definitions.loadFeedDomains(feedId)
                if (domains.isNotEmpty()) {
                    core += domains
                    loadedCoreNames += definitions.statusOf(feedId)
                        ?.source?.name ?: feedId
                }
            }
            val usingStarter = core.isEmpty()
            if (usingStarter) core += DefinitionsManager.STARTER_DOMAINS

            // Category domains + owner index from Disconnect.
            val categoryDomains =
                HashMap<String, Pair<BlockSource, String>>()
            val owners = HashMap<String, String>()
            val disconnect = definitions.loadDisconnectEntries()
            for (entry in disconnect) {
                // Defense in depth: a cache written before the
                // first-party-apex filter existed must not break
                // whole services (see DefinitionsManager).
                if (DefinitionsManager.isProtectedServiceDomain(
                        entry.domain
                    )
                ) {
                    continue
                }
                owners.putIfAbsent(entry.domain, entry.company)
                val source = when (entry.category) {
                    "Advertising" ->
                        if (Category.ADS in categories) BlockSource.ADS
                        else null
                    "Analytics", "Fingerprinting",
                    "FingerprintingInvasive", "FingerprintingGeneral" ->
                        if (Category.ANALYTICS in categories) {
                            BlockSource.ANALYTICS
                        } else {
                            null
                        }
                    "Social" ->
                        if (Category.SOCIAL in categories) {
                            BlockSource.SOCIAL
                        } else {
                            null
                        }
                    else -> null
                }
                if (source != null) {
                    categoryDomains.putIfAbsent(
                        entry.domain, source to entry.company
                    )
                }
            }

            // Native-tracker category feeds (social / phone telemetry).
            fun addNative(feedId: String, source: BlockSource) {
                val feed = DefinitionsManager.SOURCES
                    .firstOrNull { it.id == feedId } ?: return
                val owner = feed.owner ?: "Other"
                for (domain in definitions.loadFeedDomains(feedId)) {
                    owners.putIfAbsent(domain, owner)
                    categoryDomains.putIfAbsent(domain, source to owner)
                }
            }
            if (Category.SOCIAL in categories) {
                addNative("hagezi-native-tiktok", BlockSource.SOCIAL)
                if (profile == Profile.MAXIMUM) {
                    addNative(
                        "hagezi-native-tiktok-extended",
                        BlockSource.SOCIAL
                    )
                }
            }
            if (Category.PHONE_TELEMETRY in categories) {
                for (feedId in DefinitionsManager.feedIdsForCategory(
                    Category.PHONE_TELEMETRY, profile
                )) {
                    addNative(feedId, BlockSource.PHONE_TELEMETRY)
                }
            }

            val summary = buildString {
                append(profile.label).append(" profile · ")
                if (usingStarter) {
                    append(
                        "bundled starter set " +
                            "(${DefinitionsManager.STARTER_DATE}, " +
                            "${core.size} domains) — update lists for " +
                            "full coverage"
                    )
                } else {
                    append(
                        "${core.size} core domains" +
                            if (loadedCoreNames.isNotEmpty()) {
                                " (${loadedCoreNames.joinToString()})"
                            } else {
                                ""
                            }
                    )
                }
                if (categoryDomains.isNotEmpty()) {
                    append(" + ${categoryDomains.size} category domains")
                }
            }

            return FilterEngine(
                allowlist = store.allowlist().toSet(),
                customBlocks = store.customBlocks().toSet(),
                categoryDomains = categoryDomains,
                coreDomains = core,
                summary = summary,
                ownerIndex = owners
            )
        }
    }
}
